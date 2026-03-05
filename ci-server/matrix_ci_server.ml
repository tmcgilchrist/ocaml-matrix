open Cmdliner
open Matrix_ci_server

(* CR: This works around a bug in tcpip (9.0.1) Tcp_socket.shutdown which
   does not catch ENOTCONN. The proper fix belongs upstream in tcpip --
   Tcp_socket.close already catches EBADF with the same pattern. Remove
   this wrapper once https://github.com/mirage/mirage-tcpip/issues/XXX
   is resolved. *)
module Stack = struct
  include Tcpip_stack_socket.V4V6

  module TCP = struct
    include Tcpip_stack_socket.V4V6.TCP

    let shutdown fd mode =
      Lwt.catch
        (fun () -> Tcpip_stack_socket.V4V6.TCP.shutdown fd mode)
        (function
          | Unix.Unix_error (Unix.ENOTCONN, _, _) -> Lwt.return_unit
          | exn -> Lwt.fail exn)
  end
end
module Dream = Dream__mirage.Mirage.Make (Stack)
module Client_routes = Client_routes.Make (Stack)
module Federation_routes = Federation_routes.Make (Stack)
module Nss = Ca_certs_nss

let load_tls_cfg cert_path key_path =
  let read path =
    let ic = open_in path in
    let len = in_channel_length ic in
    let buf = Bytes.create len in
    really_input ic buf 0 len;
    close_in ic;
    Bytes.to_string buf
  in
  let certs =
    Result.get_ok (X509.Certificate.decode_pem_multiple (read cert_path)) in
  let key =
    Result.get_ok (X509.Private_key.decode_pem (read key_path)) in
  Result.get_ok
    (Tls.Config.server ~certificates:(`Single (certs, key)) ())

let client_server port stack info =
  let router = Dream.logger @@ Client_routes.router info in
  Dream.http ~port (Stack.tcp stack) router

let federation_server ?cfg port stack info =
  let router =
    Dream.logger @@ Federation_routes.router info in
  Dream.https ~port (Stack.tcp stack) ?cfg router

(* Rework the function for something cleaner (especially the rais part) *)
let read_key file =
  let ic = open_in file in
  let len = in_channel_length ic in
  let bytes = Bytes.create len in
  really_input ic bytes 0 len;
  match
    Rresult.R.error_msg_to_invalid_arg
      (X509.Private_key.decode_pem (Bytes.to_string bytes))
  with
  | `ED25519 key -> key, Mirage_crypto_ec.Ed25519.pub_of_priv key
  | _ -> raise @@ Invalid_argument "Not an ED25519 key"

module TLS = struct
  include Tls_mirage.Make (Stack.TCP)
  open Lwt.Infix

  let ( >>? ) = Lwt_result.bind

  type endpoint =
    Stack.TCP.t
    * Tls.Config.client
    * [ `host ] Domain_name.t option
    * Ipaddr.t
    * int

  let connect (stack, tls, host, ipaddr, port) =
    Stack.TCP.create_connection stack (ipaddr, port)
    >|= Rresult.R.reword_error (fun err -> `Read err)
    >>? fun flow ->
    client_of_flow tls ?host flow >>= fun flow -> Lwt.return flow
end

let tls_edn, _tls_protocol = Mimic.register ~priority:10 ~name:"tls" (module TLS)
let witness_stack = Mimic.make ~name:"stack"

let make_authenticator ca_cert =
  match ca_cert with
  | None -> Result.get_ok (Nss.authenticator ())
  | Some path ->
    let pem =
      let ic = open_in path in
      let len = in_channel_length ic in
      let buf = Bytes.create len in
      really_input ic buf 0 len;
      close_in ic;
      Bytes.to_string buf
    in
    let ca_certs = Result.get_ok (X509.Certificate.decode_pem_multiple pem) in
    let time () = Some (Mirage_ptime.now ()) in
    X509.Authenticator.chain_of_trust ~time ca_certs

let fill ?ca_cert ctx federation_port =
  let open Mimic in
  let authenticator = make_authenticator ca_cert in
  let k0 stack scheme port domain_name =
    match scheme with
    | `HTTP -> Lwt.return_none
    | `HTTPS -> (
      match Unix.gethostbyname (Domain_name.to_string domain_name) with
      | {Unix.h_addr_list; _} when Array.length h_addr_list > 0 ->
        let ipaddr = Ipaddr_unix.of_inet_addr h_addr_list.(0) in
        let cfg = Result.get_ok (Tls.Config.client ~authenticator ()) in
        Lwt.return_some (Stack.tcp stack, cfg, Some domain_name, ipaddr, port)
      | _ -> Lwt.return_none) in
  let k1 stack scheme port ipaddr =
    match scheme with
    | `HTTP -> Lwt.return_none
    | `HTTPS ->
      let cfg = Result.get_ok (Tls.Config.client ~authenticator ()) in
      Lwt.return_some (Stack.tcp stack, cfg, None, ipaddr, port) in
  let ctx =
    Mimic.fold tls_edn
      Fun.
        [
          req witness_stack; req Paf_cohttp.scheme;
          dft Paf_cohttp.port federation_port; req Paf_cohttp.domain_name;
        ]
      ~k:k0 ctx in
  let ctx =
    Mimic.fold tls_edn
      Fun.
        [
          req witness_stack; req Paf_cohttp.scheme;
          dft Paf_cohttp.port federation_port; req Paf_cohttp.ipaddr;
        ]
      ~k:k1 ctx in
  ctx

let sleep v = Lwt_unix.sleep (Int64.to_float v)

let stack_of_addr addr =
  let interface = Ipaddr.V4.Prefix.of_string_exn addr in
  let%lwt udp_socket =
    Udpv4v6_socket.connect ~ipv4_only:false ~ipv6_only:false interface None
  in
  let%lwt tcp_socket =
    Tcpv4v6_socket.connect ~ipv4_only:false ~ipv6_only:false interface None
  in
  Stack.connect udp_socket tcp_socket

let fill_http ?ca_cert ctx federation_port stack =
  let ctx = Mimic.add witness_stack stack ctx in
  let ctx = fill ?ca_cert Mimic.(add Paf_cohttp.sleep sleep ctx) federation_port in
  ctx

let main
    server_name
    (key_name, key_path)
    addr
    client_port
    federation_port
    store_path
    tls_cert
    tls_key
    ca_cert
    disable_rate_limit
    () =
  let priv_key, pub_key = read_key key_path in
  let tls_cfg =
    match tls_cert, tls_key with
    | Some cert, Some key -> Some (load_tls_cfg cert key)
    | _ -> None
  in
  Lwt_main.run
    (let%lwt stack = stack_of_addr addr in
     let ctx = Mimic.empty in
     let ctx = fill_http ?ca_cert ctx federation_port stack in
     let config = Irmin_git.config store_path in
     let%lwt repo = Store.Store.Repo.v config in
     let%lwt store = Store.Store.main repo in
     let info =
       Common_routes.{server_name; key_name; priv_key; pub_key; ctx; store;
                      write_lock = Lwt_mutex.create ();
                      disable_rate_limit}
     in
     Lwt.join
       [
         client_server client_port stack info;
         federation_server ?cfg:tls_cfg federation_port stack info;
       ])

let setup level =
  let style_renderer = `Ansi_tty in
  Fmt_tty.setup_std_outputs ~style_renderer ();
  Logs.set_level level;
  Logs.set_reporter (Logs_fmt.reporter ())

let server_name =
  Arg.(
    required
    & pos 0 (some string) None
    & info [] ~docv:"server_name" ~doc:"the name of the server")

let server_key =
  Arg.(
    required
    & pos 1 (some @@ pair string string) None
    & info [] ~docv:"server_key"
        ~doc:"the key name and it's path, separated by a ','")

let addr =
  Arg.(
    value
    & opt string "0.0.0.0/0"
    & info ["addr"] ~docv:"ip_address/mask" ~doc:"the ip address and it's mask")

let client_port =
  Arg.(
    value
    & opt int 8008
    & info ["client_port"] ~docv:"client_port"
        ~doc:"the port of the client API, default to 8008")

let federation_port =
  Arg.(
    value
    & opt int 8448
    & info ["federation_port"] ~docv:"federation_port"
        ~doc:"the port of the federation API, default to 8448")

let store_path =
  Arg.(
    value
    & opt string "/tmp/ocaml-matrix"
    & info ["store_path"] ~docv:"store_path"
        ~doc:"the path to the irmin git store, default to `/tmp/ocaml-matrix`")

let tls_cert =
  Arg.(
    value
    & opt (some string) None
    & info ["tls-cert"] ~docv:"FILE"
        ~doc:"path to a PEM-encoded TLS certificate chain for the federation server")

let tls_key =
  Arg.(
    value
    & opt (some string) None
    & info ["tls-key"] ~docv:"FILE"
        ~doc:"path to the PEM-encoded TLS private key for the federation server")

let ca_cert =
  Arg.(
    value
    & opt (some string) None
    & info ["ca-cert"] ~docv:"FILE"
        ~doc:"path to an additional PEM-encoded CA certificate to trust for outgoing federation")

let disable_rate_limit =
  Arg.(
    value
    & flag
    & info ["no-rate-limit"]
        ~doc:"disable rate limiting (useful for integration tests)")

let () =
  let info =
    let doc = "poc of a matrix server" in
    Cmd.info "server" ~version:"%%VERSION%%" ~doc in
  exit
  @@ Cmd.eval
       (Cmd.v info
          Term.(
            const main
            $ server_name
            $ server_key
            $ addr
            $ client_port
            $ federation_port
            $ store_path
            $ tls_cert
            $ tls_key
            $ ca_cert
            $ disable_rate_limit
            $ Term.(const setup $ Logs_cli.level ())))
