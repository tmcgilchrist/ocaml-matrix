open Matrix_common
open Matrix_ctos
open Common_routes
open Store

module Make
    (Stack : Tcpip.Stack.V4V6) =
struct
  module Dream = Dream__mirage.Mirage.Make (Stack)
  module Middleware = Middleware.Make (Stack)
  module Helper = Helper.Make (Stack)
  open Helper

  (* Convert a PDU + event_id into a client-facing Room_event *)
  let pdu_to_room_event ?event_id_str pdu =
    let open Events in
    let event = Event.make
      ~event_content:(Pdu.get_event_content pdu)
      ~event_type:(Pdu.get_event_type pdu) () in
    Room_event.make ~event
      ?event_id:event_id_str
      ~sender:(Pdu.get_sender pdu)
      ~origin:(Pdu.get_origin pdu)
      ~origin_server_ts:(Pdu.get_origin_server_ts pdu)
      ~room_id:(Pdu.get_room_id pdu)
      ()

  (* Convert a PDU + event_id into a client-facing State_event *)
  let pdu_to_state_event ?event_id_str pdu =
    let open Events in
    let room_event = pdu_to_room_event ?event_id_str pdu in
    let state_key = match Pdu.get_state_key pdu with
      | Some sk -> sk
      | None -> "" in
    State_event.make ~room_event ~state_key ()

  (* Increment and return the global event sequence counter *)
  let next_event_seq t tree =
    let%lwt current =
      let%lwt s = Store.Tree.find tree ["globals"; "event_seq"] in
      Lwt.return (match s with Some s -> (try int_of_string s with _ -> 0) | None -> 0) in
    let next = current + 1 in
    let%lwt tree = Store.Tree.add tree ["globals"; "event_seq"] (string_of_int next) in
    let _ = t in
    Lwt.return (next, tree)

  (* Store an event in the sequence index *)
  let store_event_seq tree seq room_id event_id =
    let padded = Printf.sprintf "%020d" seq in
    (* Use the first colon after the room_id sigil to reconstruct later *)
    let value = room_id ^ "\x00" ^ event_id in
    Store.Tree.add tree ["events_by_seq"; padded] value

  let login_get _request =
    Dream.json
      {|{"flows": [{"type": "m.login.password"}]}|}

  let login t request =
    let open Login.Post in
    let%lwt _request, body = Middleware.body request in
    let%lwt body = body in
    let login =
      Json_encoding.destruct Request.encoding (Ezjsonm.value_from_string body)
    in
    (* Verify that the login mechanism is password v2*)
    match Request.get_auth login with
    | Password (V2 auth) -> (
      (* Verify that the identifier mechanism is username*)
      match Authentication.Password.V2.get_identifier auth with
      | User user -> (
        (* Support both full user_id and localpart-only login *)
        let raw_user = Identifier.User.get_user user in
        let user_id =
          if String.length raw_user > 0 && raw_user.[0] = '@' then
            (* Lowercase the localpart but preserve the server name *)
            match String.index_opt raw_user ':' with
            | Some colon_pos ->
              let localpart = String.lowercase_ascii (String.sub raw_user 0 colon_pos) in
              let server = String.sub raw_user colon_pos (String.length raw_user - colon_pos) in
              localpart ^ server
            | None -> String.lowercase_ascii raw_user
          else Identifiers.User_id.to_string (String.lowercase_ascii raw_user) t.server_name in
        let%lwt pwd = Store.find t.store ["users"; user_id; "password"] in
        let%lwt deactivated = Store.find t.store ["users"; user_id; "deactivated"] in
        if deactivated = Some "true" then
          Dream.json ~status:`Forbidden
            {|{"errcode": "M_USER_DEACTIVATED", "error": "This account has been deactivated"}|}
        else
        match pwd with
        | None ->
          Dream.json ~status:`Forbidden
            {|{"errcode": "M_FORBIDDEN", "error": "Invalid username or password"}|}
        | Some pwd -> (
          (* Verify the username/password combination *)
          let password = Authentication.Password.V2.get_password auth in
          let%lwt salt = Store.get t.store ["users"; user_id; "salt"] in
          let digest = Digestif.BLAKE2B.hmac_string ~key:salt password in
          let pwd = Digestif.BLAKE2B.of_hex pwd in
          if not (Digestif.BLAKE2B.equal digest pwd) then
            Dream.json ~status:`Forbidden
              {|{"errcode": "M_FORBIDDEN", "error": "Invalid username or password"}|}
          else
            (* Reuse device_id when provided instead of appending :user_id *)
            let device =
              match Request.get_device_id login with
              | None -> Uuidm.(v4_gen (Random.State.make_self_init ()) () |> to_string)
              | Some device -> device in
            let token = Uuidm.(v4_gen (Random.State.make_self_init ()) () |> to_string) in
            Lwt_mutex.with_lock t.write_lock (fun () ->
            let%lwt tree = Store.tree t.store in
            (* If reusing a device, clean up old token *)
            let%lwt tree =
              let%lwt old_token = Store.Tree.find tree ["devices"; device; "token"] in
              match old_token with
              | Some old_tok -> Store.Tree.remove tree ["tokens"; old_tok]
              | None -> Lwt.return tree in
            (* add token *)
            let%lwt tree =
              Store.Tree.add tree ["tokens"; token; "device"] device in
            let expires_at =
              Float.to_string @@ (Unix.gettimeofday () +. 3600.) in
            let%lwt tree =
              Store.Tree.add tree ["tokens"; token; "expires_at"] expires_at
            in
            (* add device *)
            let%lwt tree =
              Store.Tree.add tree ["devices"; device; "user_id"] user_id in
            let%lwt tree =
              Store.Tree.add tree ["devices"; device; "token"] token in
            let%lwt tree =
              match Request.get_initial_device_display_name login with
              | Some dn -> Store.Tree.add tree ["devices"; device; "display_name"] dn
              | None -> Lwt.return tree in
            (* update user *)
            let%lwt tree =
              Store.Tree.add tree ["users"; user_id; "devices"; device] device
            in
            (* saving new tree *)
            let%lwt return =
              Store.set_tree
                ~info:(Helper.info t ~message:"login user")
                t.store [] tree in
            match return with
            | Ok () ->
              let response =
                Response.make ~user_id ~access_token:token ~device_id:device ()
                |> Json_encoding.construct Response.encoding
                |> Ezjsonm.value_to_string in
              Dream.json response
            | Error write_error ->
              Dream.error (fun m ->
                  m "Write error: %a"
                    (Irmin.Type.pp Store.write_error_t)
                    write_error);
              Dream.json ~status:`Internal_Server_Error
                {|{"errcode": "M_UNKNOWN"}|})))
      | _ ->
        Dream.json ~status:`Bad_Request
          {|{"errcode": "M_UNKNOWN", "error": "Bad identifier type"}|})
    | _ ->
      Dream.json ~status:`Bad_Request
        {|{"errcode": "M_UNKNOWN", "error": "Bad login type"}|}

  (** Notes:
      - Error handling again
    *)
  let logout t request =
    let open Logout.Logout in
    let%lwt () =
      match
        ( Dream.field request Middleware.logged_user,
          Dream.field request Middleware.logged_device )
      with
      | Some username, Some device -> (
        let%lwt token = Store.get t.store ["devices"; device; "token"] in
        (* remove the device data and the associated token *)
        Lwt_mutex.with_lock t.write_lock (fun () ->
        let%lwt tree = Store.tree t.store in
        let%lwt tree =
          Store.Tree.remove tree ["users"; username; "devices"; device] in
        let%lwt tree = Store.Tree.remove tree ["devices"; device] in
        let%lwt tree = Store.Tree.remove tree ["tokens"; token] in
        let%lwt return =
          Store.set_tree
            ~info:(Helper.info t ~message:"logout user")
            t.store [] tree in
        match return with
        | Ok () -> Lwt.return_unit
        | Error write_error ->
          Dream.error (fun m ->
              m "Write error: %a"
                (Irmin.Type.pp Store.write_error_t)
                write_error);
          Lwt.return_unit))
      | _ -> Lwt.return_unit
      (* should never happen if is_logged middleware is used *) in
    let response =
      Response.make ()
      |> Json_encoding.construct Response.encoding
      |> Ezjsonm.value_to_string in
    Dream.json response

  (** Notes:
      - Use the federation api ? We dont really want to do that however, as we
        want a minimalist server.
      - At least verify if the server part of the alias is the right one
    *)
  let resolve_alias t request =
    let open Room.Resolve_alias in
    let alias = Dream.param request "alias" in
    let room_alias, _ = Identifiers.Room_alias.of_string_exn alias in
    let%lwt room_id = Store.find t.store ["aliases"; room_alias] in
    match room_id with
    | None ->
      Dream.json ~status:`Not_Found
        (Fmt.str
           {|{"errcode": "M_NOT_FOUND", "error": "Room alias %s not found."}|}
           room_alias)
    | Some room_id ->
      let response =
        Response.make ~room_id ~servers:[t.server_name] ()
        |> Json_encoding.construct Response.encoding
        |> Ezjsonm.value_to_string in
      Dream.json response

  (* Helper to emit a state event during room creation, returning updated tree, auth_events, depth, last_event_id *)
  let emit_room_event ?event_type t tree room_id user_id auth_events prev_events depth event_content state_key =
    let event_type = match event_type with
      | Some et -> et
      | None -> Events.Event_content.get_type event_content in
    let event =
      Events.Pdu.make ~auth_events ~event_content ~depth
        ~origin:t.server_name ~origin_server_ts:(time ())
        ~prev_events ~prev_state:[] ~room_id ~sender:user_id
        ~signatures:[] ~state_key
        ~event_type
        () in
    let event = compute_hash_and_sign t event in
    let event_id = compute_event_reference_hash event in
    let full_id = "$" ^ event_id in
    let json_event =
      Json_encoding.construct Events.Pdu.encoding event
      |> Ezjsonm.value_to_string in
    let store_key = match state_key with
      | "" -> ["rooms"; room_id; "state"; event_type]
      | sk -> ["rooms"; room_id; "state"; event_type; sk] in
    let%lwt tree = Store.Tree.add tree store_key event_id in
    let%lwt tree = Store.Tree.add tree ["events"; event_id] json_event in
    (* Store in sequence index *)
    let%lwt seq, tree = next_event_seq t tree in
    let%lwt tree = store_event_seq tree seq room_id event_id in
    Lwt.return (tree, full_id, event_id, depth + 1)

  (* Helper to create a membership event in a room *)
  let make_membership_event t tree room_id sender target_user_id membership =
    let%lwt state_tree = Store.Tree.get_tree tree ["rooms"; room_id; "state"] in
    let%lwt create_event = Store.Tree.get state_tree ["m.room.create"] in
    let%lwt power_level = Store.Tree.get state_tree ["m.room.power_levels"] in
    let%lwt sender_member = Store.Tree.find state_tree ["m.room.member"; sender] in
    let%lwt join_rules = Store.Tree.find state_tree ["m.room.join_rules"] in
    let auth_events =
      let base = ["$" ^ create_event; "$" ^ power_level] in
      let base = match sender_member with Some m -> ("$" ^ m) :: base | None -> base in
      match join_rules with Some jr -> ("$" ^ jr) :: base | None -> base in
    let event_content =
      Events.Event_content.Member
        (Events.Event_content.Member.make ~membership ()) in
    let%lwt old_depth, prev_events = get_room_prev_events ~from_tree:tree t room_id in
    let depth = old_depth + 1 in
    let event =
      Events.Pdu.make ~auth_events ~event_content ~depth
        ~origin:t.server_name ~origin_server_ts:(time ())
        ~prev_events ~prev_state:[] ~room_id ~sender
        ~signatures:[] ~state_key:target_user_id
        ~event_type:(Events.Event_content.get_type event_content)
        () in
    let event = compute_hash_and_sign t event in
    let event_id = compute_event_reference_hash event in
    let json_event =
      Json_encoding.construct Events.Pdu.encoding event
      |> Ezjsonm.value_to_string in
    let%lwt tree = Store.Tree.add tree
      ["rooms"; room_id; "state"; "m.room.member"; target_user_id] event_id in
    let%lwt tree = Store.Tree.add tree ["events"; event_id] json_event in
    let%lwt seq, tree = next_event_seq t tree in
    let%lwt tree = store_event_seq tree seq room_id event_id in
    let json = Json_encoding.(construct (list string) [event_id]) |> Ezjsonm.value_to_string in
    let%lwt tree = Store.Tree.add tree ["rooms"; room_id; "head"] json in
    Lwt.return (tree, event, event_id)

  let create_room t request =
    let open Room.Create in
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let raw_json = Ezjsonm.value_from_string body in
    (* Extract raw creation_content before typed parsing (it may contain unknown fields) *)
    let raw_creation_content = match raw_json with
      | `O fields -> List.assoc_opt "creation_content" fields
      | _ -> None in
    let create_room =
      try Ok (Json_encoding.destruct Request.encoding raw_json)
      with _ ->
        (* Retry without creation_content (may have unknown fields that fail strict parsing) *)
        try
          let stripped = match raw_json with
            | `O fields -> `O (List.filter (fun (k, _) -> k <> "creation_content") fields)
            | v -> v in
          Ok (Json_encoding.destruct Request.encoding stripped)
        with _ -> Error () in
    match create_room with
    | Error () ->
      Dream.json ~status:`Bad_Request
        {|{"errcode": "M_BAD_JSON", "error": "Could not parse request body"}|}
    | Ok create_room ->
    let visibility = Request.get_visibility create_room in
    let alias = Request.get_room_alias_name create_room in
    let preset = Request.get_preset create_room in
    let room_version = match Request.get_room_version create_room with
      | None -> Some "6"
      | Some v -> Some v in
    (* Validate room version *)
    let valid_versions = ["1"; "2"; "3"; "4"; "5"; "6"; "7"; "8"; "9"; "10"; "11"] in
    match room_version with
    | Some v when not (List.mem v valid_versions) ->
      Dream.json ~status:`Bad_Request
        (Fmt.str {|{"errcode": "M_UNSUPPORTED_ROOM_VERSION", "error": "Unsupported room version: %s"}|} v)
    | _ ->
    (* Check alias conflicts if provided *)
    let%lwt alias_ok = match alias with
      | None -> Lwt.return true
      | Some a ->
        let%lwt existing = Store.find t.store ["aliases"; a] in
        Lwt.return (existing = None) in
    if not alias_ok then
      Dream.json ~status:`Bad_Request
        {|{"errcode": "M_ROOM_IN_USE", "error": "Room alias already in use"}|}
    else
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
    Lwt_mutex.with_lock t.write_lock (fun () ->
    (* Determine join_rules based on visibility and preset *)
    let is_public = match preset with
      | Some Room.Create.Request.Preset.Public -> true
      | Some _ -> false
      | None -> (match visibility with Some Room.Visibility.Public -> true | _ -> false) in
    let join_rule =
      if is_public then Events.Event_content.Join_rules.Public
      else Events.Event_content.Join_rules.Invite in
    let%lwt tree = Store.tree t.store in
    let room_id =
      "!" ^ Uuidm.(v4_gen (Random.State.make_self_init ()) () |> to_string) ^ ":" ^ t.server_name in
    let auth_events = [] in
    let depth = 1 in
    let prev_events = [] in
    (* 1. m.room.create *)
    let creation_content = Request.get_creation_content create_room in
    let base_create = match creation_content with
      | Some cc ->
        let federate = Events.Event_content.Create.get_federate cc in
        let predecessor = Events.Event_content.Create.get_predecessor cc in
        Events.Event_content.Create.make ~creator:user_id
          ?federate ?room_version ?predecessor ()
      | None ->
        Events.Event_content.Create.make ~creator:user_id
          ?room_version () in
    (* If raw creation_content has unknown fields, merge them into the event as Raw *)
    let event_content, create_event_type =
      match raw_creation_content with
      | Some (`O cc_fields) ->
        let has_unknown = List.exists (fun (k, _) ->
          k <> "creator" && k <> "m.federate" && k <> "room_version" && k <> "predecessor") cc_fields in
        if has_unknown then
          let base_json = Json_encoding.construct Events.Event_content.Create.encoding base_create in
          let extra_fields = List.filter (fun (k, _) ->
            k <> "creator" && k <> "m.federate" && k <> "room_version" && k <> "predecessor") cc_fields in
          let merged = match base_json with
            | `O base_fields -> `O (base_fields @ extra_fields)
            | v -> v in
          Events.Event_content.Raw merged, Some "m.room.create"
        else
          Events.Event_content.Create base_create, None
      | _ -> Events.Event_content.Create base_create, None in
    let%lwt tree, create_hash, _eid, depth =
      emit_room_event ?event_type:create_event_type t tree room_id user_id auth_events prev_events depth event_content "" in
    let auth_events = [create_hash] in
    (* 2. m.room.member (creator joins) *)
    let event_content =
      Events.Event_content.Member
        (Events.Event_content.Member.make ~avatar_url:None
           ~displayname:(Some user_id) ~membership:Join ()) in
    let%lwt tree, member_hash, _eid, depth =
      emit_room_event t tree room_id user_id auth_events [create_hash] depth event_content user_id in
    let auth_events = [create_hash; member_hash] in
    (* 3. m.room.power_levels *)
    let event_content =
      Events.Event_content.Power_levels
        (let open Events.Event_content.Power_levels in
        match Request.get_power_level_content_override create_room with
        | None ->
          make
            ?ban:(Some 50) ?kick:(Some 50) ?redact:(Some 50)
            ?events:(Some []) ?events_default:(Some 0)
            ?state_default:(Some 50) ?invite:(Some 0)
            ?notifications:(Some (Notifications.make ~room:50 ()))
            ?users:(Some [user_id, 100])
            ?users_default:(Some 0) ()
        | Some pl ->
          let default_if_none getter setter default v =
            match getter v with Some _ -> v | None -> setter v (Some default) in
          let pl = default_if_none get_users set_users [user_id, 100] pl in
          let pl = default_if_none get_users_default set_users_default 0 pl in
          let pl = default_if_none get_ban set_ban 50 pl in
          let pl = default_if_none get_kick set_kick 50 pl in
          let pl = default_if_none get_redact set_redact 50 pl in
          let pl = default_if_none get_events set_events [] pl in
          let pl = default_if_none get_events_default set_events_default 0 pl in
          let pl = default_if_none get_state_default set_state_default 50 pl in
          let pl = default_if_none get_invite set_invite 0 pl in
          let pl = match get_notifications pl with
            | Some _ -> pl
            | None -> set_notifications pl (Some (Notifications.make ~room:50 ())) in
          pl) in
    let%lwt tree, power_hash, _eid, depth =
      emit_room_event t tree room_id user_id auth_events [member_hash] depth event_content "" in
    let auth_events = [create_hash; member_hash; power_hash] in
    (* 4. m.room.join_rules *)
    let event_content =
      Events.Event_content.Join_rules
        (Events.Event_content.Join_rules.make ~join_rule ()) in
    let%lwt tree, _jrhash, last_eid, depth =
      emit_room_event t tree room_id user_id auth_events [power_hash] depth event_content "" in
    (* 5. m.room.history_visibility *)
    let event_content =
      Events.Event_content.History_visibility
        (Events.Event_content.History_visibility.make ~visibility:Shared ()) in
    let%lwt tree, _hvhash, last_eid, depth =
      emit_room_event t tree room_id user_id auth_events ["$" ^ last_eid] depth event_content "" in
    (* 6. m.room.name (if provided) *)
    let%lwt tree, last_eid, depth = match Request.get_name create_room with
      | Some name ->
        let event_content = Events.Event_content.Name (Events.Event_content.Name.make ~name ()) in
        let%lwt tree, _h, eid, depth =
          emit_room_event t tree room_id user_id auth_events ["$" ^ last_eid] depth event_content "" in
        Lwt.return (tree, eid, depth)
      | None -> Lwt.return (tree, last_eid, depth) in
    (* 7. canonical_alias (if alias provided) *)
    let%lwt tree, last_eid, depth = match alias with
      | Some a ->
        let fqa = Fmt.str "#%s:%s" a t.server_name in
        let event_content =
          Events.Event_content.Canonical_alias
            (Events.Event_content.Canonical_alias.make ~alias:(Some fqa) ()) in
        let%lwt tree, _h, eid, depth =
          emit_room_event t tree room_id user_id auth_events ["$" ^ last_eid] depth event_content "" in
        Lwt.return (tree, eid, depth)
      | None -> Lwt.return (tree, last_eid, depth) in
    (* 8. initial_state events *)
    let%lwt tree, last_eid, depth = match Request.get_initial_state create_room with
      | None | Some [] -> Lwt.return (tree, last_eid, depth)
      | Some initial_events ->
        Lwt_list.fold_left_s (fun (tree, prev_eid, d) state_event ->
          let event_content = Events.State_event.get_event_content state_event in
          let sk = Events.State_event.get_state_key state_event in
          let%lwt tree, _h, eid, d =
            emit_room_event t tree room_id user_id auth_events ["$" ^ prev_eid] d event_content sk in
          Lwt.return (tree, eid, d)
        ) (tree, last_eid, depth) initial_events in
    (* 9. m.room.topic (if provided) - after initial_state so explicit topic takes precedence *)
    let%lwt tree, last_eid, depth = match Request.get_topic create_room with
      | Some topic ->
        let event_content = Events.Event_content.Topic (Events.Event_content.Topic.make ~topic ()) in
        let%lwt tree, _h, eid, depth =
          emit_room_event t tree room_id user_id auth_events ["$" ^ last_eid] depth event_content "" in
        Lwt.return (tree, eid, depth)
      | None -> Lwt.return (tree, last_eid, depth) in
    (* Write head before invite processing so make_membership_event can read it *)
    let json = Json_encoding.(construct (list string) [last_eid]) |> Ezjsonm.value_to_string in
    let%lwt tree = Store.Tree.add tree ["rooms"; room_id; "head"] json in
    (* 10. Process invite list *)
    let%lwt tree, last_eid, _depth = match Request.get_invite create_room with
      | None | Some [] -> Lwt.return (tree, last_eid, depth)
      | Some invitees ->
        Lwt_list.fold_left_s (fun (tree, _prev_eid, d) target ->
          let%lwt tree, _event, eid =
            make_membership_event t tree room_id user_id target
              Events.Event_content.Membership.Invite in
          let%lwt tree = Store.Tree.add tree
            ["users"; target; "rooms"; room_id] "invite" in
          Lwt.return (tree, eid, d)
        ) (tree, last_eid, depth) invitees in
    (* Save the head *)
    let json = Json_encoding.(construct (list string) [last_eid]) |> Ezjsonm.value_to_string in
    let%lwt tree = Store.Tree.add tree ["rooms"; room_id; "head"] json in
    (* Save alias if provided *)
    let%lwt tree = match alias with
      | Some a -> Store.Tree.add tree ["aliases"; a] room_id
      | None -> Lwt.return tree in
    (* Store directory visibility *)
    let%lwt tree = match visibility with
      | Some Room.Visibility.Public ->
        Store.Tree.add tree ["rooms"; room_id; "directory_visibility"] "public"
      | _ -> Lwt.return tree in
    (* Track room membership for user *)
    let%lwt tree = Store.Tree.add tree ["users"; user_id; "rooms"; room_id] "join" in
    (* Save *)
    let%lwt return =
      Store.set_tree ~info:(Helper.info t ~message:"create room") t.store [] tree in
    match return with
    | Ok () ->
      let response = Response.make ~room_id ()
        |> Json_encoding.construct Response.encoding
        |> Ezjsonm.value_to_string in
      Dream.json response
    | Error write_error ->
      Dream.error (fun m ->
          m "Write error: %a" (Irmin.Type.pp Store.write_error_t) write_error);
      Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  (* Note:
     - Work on the event decoding
     - Check previous state ?
     - Do some actions depending on the state (aliases ?)
  *)
  let state t request ~with_state_key =
    let open Room_event.Put.State_event in
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    if String.length body > 65536 then
      Dream.json ~status:`Payload_Too_Large
        {|{"errcode": "M_TOO_LARGE", "error": "Event is too large"}|}
    else
    let room_id = Dream.param request "room_id" in
    let event_type = Dream.param request "event_type" in
    let json = Ezjsonm.value_from_string body in
    let open Events.Event_content in
    let state =
      match event_type with
      | "m.room.aliases" ->
        Ok (Aliases (Json_encoding.destruct Aliases.encoding json))
      | "m.room.canonical_alias" ->
        Ok
          (Canonical_alias
             (Json_encoding.destruct Canonical_alias.encoding json))
      | "m.room.create" ->
        Ok (Create (Json_encoding.destruct Create.encoding json))
      | "m.room.join_rules" ->
        Ok (Join_rules (Json_encoding.destruct Join_rules.encoding json))
      | "m.room.member" ->
        Ok (Member (Json_encoding.destruct Member.encoding json))
      | "m.room.power_levels" ->
        Ok (Power_levels (Json_encoding.destruct Power_levels.encoding json))
      | "m.room.history_visibility" ->
        Ok
          (History_visibility
             (Json_encoding.destruct History_visibility.encoding json))
      | "m.room.third_party_invite" ->
        Ok
          (Third_party_invite
             (Json_encoding.destruct Third_party_invite.encoding json))
      | "m.room.guest_access" ->
        Ok (Guest_access (Json_encoding.destruct Guest_access.encoding json))
      | "m.room.server_acl" ->
        Ok (Server_acl (Json_encoding.destruct Server_acl.encoding json))
      | "m.room.tombstone" ->
        Ok (Tombstone (Json_encoding.destruct Tombstone.encoding json))
      | "m.room.encryption" ->
        Ok (Encryption (Json_encoding.destruct Encryption.encoding json))
      | "m.room.encrypted" ->
        Ok (Encrypted (Json_encoding.destruct Encrypted.encoding json))
      | "m.room.message" ->
        Ok (Message (Json_encoding.destruct Message.encoding json))
      | "m.room.name" -> Ok (Name (Json_encoding.destruct Name.encoding json))
      | "m.room.topic" ->
        Ok (Topic (Json_encoding.destruct Topic.encoding json))
      | "m.room.avatar" ->
        Ok (Avatar (Json_encoding.destruct Avatar.encoding json))
      | "m.room.pinned_events" ->
        Ok (Pinned (Json_encoding.destruct Pinned_events.encoding json))
      | "m.call.invite" ->
        Ok (Invite (Json_encoding.destruct Call.Invite.encoding json))
      | "m.call.candidates" ->
        Ok (Candidates (Json_encoding.destruct Call.Candidates.encoding json))
      | "m.call.answer" ->
        Ok (Answer (Json_encoding.destruct Call.Answer.encoding json))
      | "m.call.hangup" ->
        Ok (Hangup (Json_encoding.destruct Call.Hangup.encoding json))
      | "m.presence" ->
        Ok (Presence (Json_encoding.destruct Presence.encoding json))
      | "m.push_rules" ->
        Ok (Push_rules (Json_encoding.destruct Push_rules.encoding json))
      | "m.typing" -> Ok (Typing (Json_encoding.destruct Typing.encoding json))
      | "m.receipt" ->
        Ok (Receipt (Json_encoding.destruct Receipt.encoding json))
      | "m.fully_read" ->
        Ok (Fully_read (Json_encoding.destruct Fully_read.encoding json))
      | "m.tag" -> Ok (Tag (Json_encoding.destruct Tag.encoding json))
      | "m.direct" -> Ok (Direct (Json_encoding.destruct Direct.encoding json))
      | "m.room_key" ->
        Ok (Room_key (Json_encoding.destruct Room_key.encoding json))
      | "m.room_key_request" ->
        Ok
          (Room_key_request
             (Json_encoding.destruct Room_key_request.encoding json))
      | "m.forwarded_room_key" ->
        Ok
          (Forwarded_room_key
             (Json_encoding.destruct Forwarded_room_key.encoding json))
      | _ ->
        Ok (Events.Event_content.Raw json) in
    match state with
    | Error _ -> Dream.json ~status:`Bad_Request {|{"errcode": "M_UNKNOWN"}|}
    | Ok event_content -> (
      (* Validate canonical alias if setting one *)
      let%lwt validation_error = match event_content with
        | Events.Event_content.Canonical_alias ca ->
          let alias_opt = Option.join (Events.Event_content.Canonical_alias.get_alias ca) in
          let alt_aliases = match Events.Event_content.Canonical_alias.get_alt_aliases ca with
            | None -> [] | Some l -> l in
          let all_aliases = (match alias_opt with Some a -> [a] | None -> []) @ alt_aliases in
          Lwt_list.fold_left_s (fun err alias ->
            match err with
            | Some _ -> Lwt.return err
            | None ->
              match (try Some (Identifiers.Room_alias.of_string_exn alias) with _ -> None) with
              | None -> Lwt.return_some ("M_INVALID_PARAM", Fmt.str "Invalid alias: %s" alias)
              | Some (room_alias, _) ->
                let%lwt target = Store.find t.store ["aliases"; room_alias] in
                match target with
                | None -> Lwt.return_some ("M_BAD_ALIAS", Fmt.str "Room alias %s not found" alias)
                | Some rid when rid <> room_id ->
                  Lwt.return_some ("M_BAD_ALIAS", Fmt.str "Room alias %s does not point to this room" alias)
                | _ -> Lwt.return_none
          ) None all_aliases
        | _ -> Lwt.return_none in
      match validation_error with
      | Some (errcode, err) ->
        Dream.json ~status:`Bad_Request
          (Fmt.str {|{"errcode": "%s", "error": "%s"}|} errcode err)
      | None ->
      match Dream.field request Middleware.logged_user with
      | Some user_id ->
        let%lwt b = Helper.is_room_user t room_id user_id in
        if b then (
          let state_key, store_key =
            if with_state_key then
              let state_key = Dream.param request "state_key" in
              state_key, ["rooms"; room_id; "state"; event_type; state_key]
            else "", ["rooms"; room_id; "state"; event_type] in
          Lwt_mutex.with_lock t.write_lock (fun () ->
          let%lwt tree = Store.tree t.store in
          let%lwt state_tree =
            Store.Tree.get_tree tree ["rooms"; room_id; "state"] in
          let%lwt create_event = Store.Tree.get state_tree ["m.room.create"] in
          let%lwt power_level =
            Store.Tree.get state_tree ["m.room.power_levels"] in
          let%lwt member =
            Store.Tree.get state_tree ["m.room.member"; user_id] in
          let%lwt old_depth, prev_events = get_room_prev_events t room_id in
          let depth = old_depth + 1 in
          let event =
            Events.Pdu.make
              ~auth_events:["$" ^ create_event; "$" ^ power_level; "$" ^ member]
              ~event_content ~depth ~origin:t.server_name
              ~origin_server_ts:(time ()) ~prev_events ~prev_state:[] ~room_id
              ~sender:user_id ~signatures:[]
              ~event_type
              ~state_key () in
          let event = compute_hash_and_sign t event in
          let event_id = compute_event_reference_hash event in
          let json_event =
            Json_encoding.construct Events.Pdu.encoding event
            |> Ezjsonm.value_to_string in
          let%lwt tree = Store.Tree.add tree store_key event_id in
          let%lwt tree = Store.Tree.add tree ["events"; event_id] json_event in
          (* track in event sequence *)
          let%lwt seq, tree = next_event_seq t tree in
          let%lwt tree = store_event_seq tree seq room_id event_id in
          (* save the new head of the events *)
          let json =
            Json_encoding.(construct (list string) [event_id])
            |> Ezjsonm.value_to_string in
          let%lwt tree = Store.Tree.add tree ["rooms"; room_id; "head"] json in
          (* saving update tree *)
          let%lwt return =
            Store.set_tree
              ~info:(Helper.info t ~message:"set state")
              t.store [] tree in
          match return with
          | Ok () ->
            let%lwt () = notify_room_servers t room_id [event] in
            let event_id = "$" ^ event_id in
            let response =
              Response.make ~event_id ()
              |> Json_encoding.construct Response.encoding
              |> Ezjsonm.value_to_string in
            Dream.json response
          | Error write_error ->
            Dream.error (fun m ->
                m "Write error: %a"
                  (Irmin.Type.pp Store.write_error_t)
                  write_error);
            Dream.json ~status:`Internal_Server_Error
              {|{"errcode": "M_UNKNOWN"}|}))
        else
          Dream.json ~status:`Unauthorized
            {|{"errcode": "M_FORBIDDEN", "error": "Not a room user"}|}
      | None -> assert false)

  (** Notes:
      - Properly use the ID
      - Ensure indempotency
    *)
  let send t request =
    let open Room_event.Put.Message_event in
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    if String.length body > 65536 then
      Dream.json ~status:`Payload_Too_Large
        {|{"errcode": "M_TOO_LARGE", "error": "Event is too large"}|}
    else
    let event_type = Dream.param request "event_type" in
    match Dream.field request Middleware.logged_user with
    | Some user_id ->
      let room_id = Dream.param request "room_id" in
      let%lwt b = Helper.is_room_user t room_id user_id in
      if b then (
        (* Parse event content based on event type *)
        let event_content =
          if event_type = "m.room.message" then
            let message =
              Json_encoding.destruct Request.encoding (Ezjsonm.value_from_string body) in
            let message_content = Request.get_event message in
            Events.Event_content.Message message_content
          else
            let json = Ezjsonm.value_from_string body in
            Events.Event_content.Raw json in
        Lwt_mutex.with_lock t.write_lock (fun () ->
        let%lwt tree = Store.tree t.store in
        let%lwt state_tree =
          Store.Tree.get_tree tree ["rooms"; room_id; "state"] in
        let%lwt create_event = Store.Tree.get state_tree ["m.room.create"] in
        let%lwt power_level =
          Store.Tree.get state_tree ["m.room.power_levels"] in
        let%lwt member = Store.Tree.get state_tree ["m.room.member"; user_id] in
        let%lwt old_depth, prev_events = get_room_prev_events t room_id in
        let depth = old_depth + 1 in
        let event =
          Events.Pdu.make
            ~auth_events:["$" ^ create_event; "$" ^ power_level; "$" ^ member]
            ~event_content ~depth ~origin:t.server_name
            ~origin_server_ts:(time ()) ~prev_events ~prev_state:[] ~room_id
            ~sender:user_id ~signatures:[]
            ~event_type
            () in
        let event = compute_hash_and_sign t event in
        let event_id = compute_event_reference_hash event in
        let json_event =
          Json_encoding.construct Events.Pdu.encoding event
          |> Ezjsonm.value_to_string in
        let%lwt tree = Store.Tree.add tree ["events"; event_id] json_event in
        (* track in event sequence *)
        let%lwt seq, tree = next_event_seq t tree in
        let%lwt tree = store_event_seq tree seq room_id event_id in
        (* save the new head of the events *)
        let json =
          Json_encoding.(construct (list string) [event_id])
          |> Ezjsonm.value_to_string in
        let%lwt tree = Store.Tree.add tree ["rooms"; room_id; "head"] json in
        (* saving update tree *)
        let%lwt return =
          Store.set_tree
            ~info:(Helper.info t ~message:"set message")
            t.store [] tree in
        match return with
        | Ok () ->
          let%lwt () = notify_room_servers t room_id [event] in
          let event_id = "$" ^ event_id in
          let response =
            Response.make ~event_id ()
            |> Json_encoding.construct Response.encoding
            |> Ezjsonm.value_to_string in
          Dream.json response
        | Error write_error ->
          Dream.error (fun m ->
              m "Write error: %a"
                (Irmin.Type.pp Store.write_error_t)
                write_error);
          Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|}))
      else
        Dream.json ~status:`Unauthorized
          {|{"errcode": "M_FORBIDDEN", "error": "Not a room user"}|}
    | None -> assert false
  (* Should obviously return a 401 instead: If this case
     was to happen, it would mean that the user of the matrix library has
     forgotten to use the authentication middleware. But we might prefer having
     a clean error than a simple raise. Or maybe a 5XX would be more appropriate *)

  let join_room t request =
    try%lwt
    let%lwt request, body = Middleware.body request in
    let%lwt _body = body in
    let room_id_or_alias = Dream.param request "room_id_or_alias" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      (* Resolve alias if needed *)
      let%lwt room_id =
        if String.length room_id_or_alias > 0 && room_id_or_alias.[0] = '#' then
          let room_alias, _ = Identifiers.Room_alias.of_string_exn room_id_or_alias in
          let%lwt rid = Store.find t.store ["aliases"; room_alias] in
          Lwt.return rid
        else Lwt.return (Some room_id_or_alias) in
      match room_id with
      | None ->
        Dream.json ~status:`Not_Found
          {|{"errcode": "M_NOT_FOUND", "error": "Room not found"}|}
      | Some room_id ->
        (* Check if already joined *)
        let%lwt already = Helper.is_room_user t room_id user_id in
        if already then
          Dream.json (Fmt.str {|{"room_id": "%s"}|} room_id)
        else
          (* Check join rules *)
          let%lwt join_rules_id = Store.find t.store
            ["rooms"; room_id; "state"; "m.room.join_rules"] in
          let%lwt can_join = match join_rules_id with
            | None -> Lwt.return true (* default to allowing *)
            | Some eid ->
              let%lwt json = Store.get t.store ["events"; eid] in
              let event = Json_encoding.destruct Events.State_event.encoding
                (Ezjsonm.value_from_string json) in
              (match Events.State_event.get_event_content event with
               | Join_rules jr ->
                 let rule = Events.Event_content.Join_rules.get_join_rule jr in
                 Lwt.return (rule = Events.Event_content.Join_rules.Public)
               | _ -> Lwt.return false) in
          (* Also allow joining if user has been invited *)
          let%lwt is_invited =
            let%lwt mem = Store.find t.store ["users"; user_id; "rooms"; room_id] in
            Lwt.return (mem = Some "invite") in
          if not can_join && not is_invited then
            Dream.json ~status:`Forbidden
              {|{"errcode": "M_FORBIDDEN", "error": "You are not invited to this room"}|}
          else
            Lwt_mutex.with_lock t.write_lock (fun () ->
            let%lwt tree = Store.tree t.store in
            let%lwt tree, _event, _eid =
              make_membership_event t tree room_id user_id user_id
                Events.Event_content.Membership.Join in
            let%lwt tree = Store.Tree.add tree
              ["users"; user_id; "rooms"; room_id] "join" in
            let%lwt return =
              Store.set_tree ~info:(Helper.info t ~message:"join room")
                t.store [] tree in
            match return with
            | Ok () -> Dream.json (Fmt.str {|{"room_id": "%s"}|} room_id)
            | Error we ->
              Dream.error (fun m ->
                m "Write error: %a" (Irmin.Type.pp Store.write_error_t) we);
              Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})
    with exn ->
      Dream.json ~status:`Internal_Server_Error
        (Fmt.str {|{"errcode": "M_UNKNOWN", "error": "%s"}|} (Printexc.to_string exn))

  let join_room_by_id t request =
    try%lwt
    let%lwt request, body = Middleware.body request in
    let%lwt _body = body in
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt already = Helper.is_room_user t room_id user_id in
      if already then
        Dream.json (Fmt.str {|{"room_id": "%s"}|} room_id)
      else
        let%lwt join_rules_id = Store.find t.store
          ["rooms"; room_id; "state"; "m.room.join_rules"] in
        let%lwt can_join = match join_rules_id with
          | None -> Lwt.return true
          | Some eid ->
            let%lwt json = Store.get t.store ["events"; eid] in
            let event = Json_encoding.destruct Events.State_event.encoding
              (Ezjsonm.value_from_string json) in
            (match Events.State_event.get_event_content event with
             | Join_rules jr ->
               let rule = Events.Event_content.Join_rules.get_join_rule jr in
               Lwt.return (rule = Events.Event_content.Join_rules.Public)
             | _ -> Lwt.return false) in
        let%lwt is_invited =
          let%lwt mem = Store.find t.store ["users"; user_id; "rooms"; room_id] in
          Lwt.return (mem = Some "invite") in
        if not can_join && not is_invited then
          Dream.json ~status:`Forbidden
            {|{"errcode": "M_FORBIDDEN", "error": "You are not invited to this room"}|}
        else
          Lwt_mutex.with_lock t.write_lock (fun () ->
          let%lwt tree = Store.tree t.store in
          let%lwt tree, _event, _eid =
            make_membership_event t tree room_id user_id user_id
              Events.Event_content.Membership.Join in
          let%lwt tree = Store.Tree.add tree
            ["users"; user_id; "rooms"; room_id] "join" in
          let%lwt return =
            Store.set_tree ~info:(Helper.info t ~message:"join room")
              t.store [] tree in
          match return with
          | Ok () -> Dream.json (Fmt.str {|{"room_id": "%s"}|} room_id)
          | Error we ->
            Dream.error (fun m ->
              m "Write error: %a" (Irmin.Type.pp Store.write_error_t) we);
            Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})
    with exn ->
      Dream.json ~status:`Internal_Server_Error
        (Fmt.str {|{"errcode": "M_UNKNOWN", "error": "%s"}|} (Printexc.to_string exn))

  let leave_room t request =
    try%lwt
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree, _event, _eid =
        make_membership_event t tree room_id user_id user_id
          Events.Event_content.Membership.Leave in
      let%lwt tree = Store.Tree.add tree
        ["users"; user_id; "rooms"; room_id] "leave" in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"leave room")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error we ->
        Dream.error (fun m ->
          m "Write error: %a" (Irmin.Type.pp Store.write_error_t) we);
        Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})
    with exn ->
      Dream.json ~status:`Internal_Server_Error
        (Fmt.str {|{"errcode": "M_UNKNOWN", "error": "%s"}|} (Printexc.to_string exn))

  let forget_room t request =
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt membership = Store.find t.store ["users"; user_id; "rooms"; room_id] in
      match membership with
      | Some "join" ->
        Dream.json ~status:`Bad_Request
          {|{"errcode": "M_UNKNOWN", "error": "Cannot forget a room you are still in. Leave first."}|}
      | _ ->
        Lwt_mutex.with_lock t.write_lock (fun () ->
        let%lwt tree = Store.tree t.store in
        let%lwt tree = Store.Tree.remove tree ["users"; user_id; "rooms"; room_id] in
        let%lwt return =
          Store.set_tree ~info:(Helper.info t ~message:"forget room")
            t.store [] tree in
        match return with
        | Ok () -> Dream.json {|{}|}
        | Error we ->
          Dream.error (fun m ->
            m "Write error: %a" (Irmin.Type.pp Store.write_error_t) we);
          Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let invite_to_room t request =
    try%lwt
    let open Joining.Invite in
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let invite_req =
      Json_encoding.destruct Request.encoding (Ezjsonm.value_from_string body) in
    let target = Request.get_user_id invite_req in
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree, _event, _eid =
        make_membership_event t tree room_id user_id target
          Events.Event_content.Membership.Invite in
      let%lwt tree = Store.Tree.add tree
        ["users"; target; "rooms"; room_id] "invite" in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"invite to room")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error we ->
        Dream.error (fun m ->
          m "Write error: %a" (Irmin.Type.pp Store.write_error_t) we);
        Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})
    with exn ->
      Dream.json ~status:`Internal_Server_Error
        (Fmt.str {|{"errcode": "M_UNKNOWN", "error": "%s"}|} (Printexc.to_string exn))

  let kick_from_room t request =
    try%lwt
    let open Leaving.Kick in
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let kick_req =
      Json_encoding.destruct Request.encoding (Ezjsonm.value_from_string body) in
    let target = Request.get_user_id kick_req in
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree, _event, _eid =
        make_membership_event t tree room_id user_id target
          Events.Event_content.Membership.Leave in
      let%lwt tree = Store.Tree.add tree
        ["users"; target; "rooms"; room_id] "leave" in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"kick from room")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error we ->
        Dream.error (fun m ->
          m "Write error: %a" (Irmin.Type.pp Store.write_error_t) we);
        Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})
    with exn ->
      Dream.json ~status:`Internal_Server_Error
        (Fmt.str {|{"errcode": "M_UNKNOWN", "error": "%s"}|} (Printexc.to_string exn))

  let ban_from_room t request =
    try%lwt
    let open Banning.Ban in
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let ban_req =
      Json_encoding.destruct Request.encoding (Ezjsonm.value_from_string body) in
    let target = Request.get_user_id ban_req in
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree, _event, _eid =
        make_membership_event t tree room_id user_id target
          Events.Event_content.Membership.Ban in
      let%lwt tree = Store.Tree.add tree
        ["users"; target; "rooms"; room_id] "ban" in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"ban from room")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error we ->
        Dream.error (fun m ->
          m "Write error: %a" (Irmin.Type.pp Store.write_error_t) we);
        Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})
    with exn ->
      Dream.json ~status:`Internal_Server_Error
        (Fmt.str {|{"errcode": "M_UNKNOWN", "error": "%s"}|} (Printexc.to_string exn))

  let unban_from_room t request =
    let open Banning.Unban in
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let unban_req =
      Json_encoding.destruct Request.encoding (Ezjsonm.value_from_string body) in
    let target = Request.get_user_id unban_req in
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree, _event, _eid =
        make_membership_event t tree room_id user_id target
          Events.Event_content.Membership.Leave in
      let%lwt tree = Store.Tree.add tree
        ["users"; target; "rooms"; room_id] "leave" in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"unban from room")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error we ->
        Dream.error (fun m ->
          m "Write error: %a" (Irmin.Type.pp Store.write_error_t) we);
        Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let create_alias t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let alias = Dream.param request "alias" in
    let room_alias, _ = Identifiers.Room_alias.of_string_exn alias in
    let req = Json_encoding.destruct Room.Create_alias.Request.encoding
      (Ezjsonm.value_from_string body) in
    let room_id = Room.Create_alias.Request.get_room_id req in
    let%lwt existing = Store.find t.store ["aliases"; room_alias] in
    match existing with
    | Some _ ->
      Dream.json ~status:`Conflict
        {|{"errcode": "M_UNKNOWN", "error": "Room alias already exists"}|}
    | None ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree = Store.Tree.add tree ["aliases"; room_alias] room_id in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"create alias")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error _we ->
        Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let delete_alias t request =
    let alias = Dream.param request "alias" in
    let room_alias, _ = Identifiers.Room_alias.of_string_exn alias in
    let%lwt existing = Store.find t.store ["aliases"; room_alias] in
    match existing with
    | None ->
      Dream.json ~status:`Not_Found
        {|{"errcode": "M_NOT_FOUND", "error": "Room alias not found"}|}
    | Some _ ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree = Store.Tree.remove tree ["aliases"; room_alias] in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"delete alias")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error _we ->
        Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let get_room_aliases t request =
    let room_id = Dream.param request "room_id" in
    let%lwt tree = Store.tree t.store in
    let%lwt aliases = Store.Tree.list tree ["aliases"] in
    let%lwt matching = Lwt_list.filter_map_s (fun (alias_name, alias_tree) ->
      let%lwt rid = Store.Tree.get alias_tree [] in
      if rid = room_id then
        Lwt.return_some (Fmt.str "#%s:%s" alias_name t.server_name)
      else Lwt.return_none
    ) aliases in
    Dream.json (Fmt.str {|{"aliases": %s}|}
      (Json_encoding.(construct (list Json_encoding.string) matching) |> Ezjsonm.value_to_string))

  let get_joined_rooms t request =
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt tree = Store.tree t.store in
      let%lwt user_rooms = Store.Tree.list tree ["users"; user_id; "rooms"] in
      let%lwt joined = Lwt_list.filter_map_s (fun (room_id, room_tree) ->
        let%lwt membership = Store.Tree.get room_tree [] in
        if membership = "join" then Lwt.return_some room_id
        else Lwt.return_none
      ) user_rooms in
      Dream.json (Fmt.str {|{"joined_rooms": %s}|}
        (Json_encoding.(construct (list Json_encoding.string) joined) |> Ezjsonm.value_to_string))

  let get_room_state t request =
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt b = Helper.is_room_user t room_id user_id in
      if not b then
        Dream.json ~status:`Forbidden
          {|{"errcode": "M_FORBIDDEN", "error": "Not a room member"}|}
      else
        let%lwt tree = Store.tree t.store in
        let%lwt state_tree = Store.Tree.find_tree tree ["rooms"; room_id; "state"] in
        let%lwt state_events = match state_tree with
          | None -> Lwt.return []
          | Some st ->
            Store.Tree.fold
              ~contents:(fun _path event_id events ->
                let%lwt json = Store.Tree.find tree ["events"; event_id] in
                match json with
                | None -> Lwt.return events
                | Some json ->
                  let event = Json_encoding.destruct Events.Pdu.encoding
                    (Ezjsonm.value_from_string json) in
                  let se = pdu_to_state_event ~event_id_str:("$" ^ event_id) event in
                  Lwt.return (se :: events))
              st [] in
        let json = Json_encoding.construct
          (Json_encoding.list Events.State_event.encoding) state_events
          |> Ezjsonm.value_to_string in
        Dream.json json

  let get_room_state_event t request ~with_state_key =
    let room_id = Dream.param request "room_id" in
    let event_type = Dream.param request "event_type" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt b = Helper.is_room_user t room_id user_id in
      if not b then
        Dream.json ~status:`Forbidden
          {|{"errcode": "M_FORBIDDEN", "error": "Not a room member"}|}
      else
        let store_key = if with_state_key then
          let state_key = Dream.param request "state_key" in
          ["rooms"; room_id; "state"; event_type; state_key]
        else ["rooms"; room_id; "state"; event_type] in
        let%lwt event_id = Store.find t.store store_key in
        match event_id with
        | None ->
          Dream.json ~status:`Not_Found
            {|{"errcode": "M_NOT_FOUND", "error": "State event not found"}|}
        | Some eid ->
          let%lwt json = Store.get t.store ["events"; eid] in
          let event = Json_encoding.destruct Events.Pdu.encoding
            (Ezjsonm.value_from_string json) in
          let format = Dream.query request "format" in
          (match format with
          | Some "event" ->
            let state_event = pdu_to_state_event ~event_id_str:("$" ^ eid) event in
            let resp_json = Json_encoding.construct Events.State_event.encoding state_event
              |> Ezjsonm.value_to_string in
            Dream.json resp_json
          | _ ->
            let content_json = Json_encoding.construct Events.Event_content.encoding
              (Events.Pdu.get_event_content event) |> Ezjsonm.value_to_string in
            Dream.json content_json)

  let get_room_event t request =
    let room_id = Dream.param request "room_id" in
    let event_id_param = Dream.param request "event_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt b = Helper.is_room_user t room_id user_id in
      if not b then
        Dream.json ~status:`Forbidden
          {|{"errcode": "M_FORBIDDEN", "error": "Not a room member"}|}
      else
        let event_id = Identifiers.Event_id.of_string_exn event_id_param in
        let%lwt json = Store.find t.store ["events"; event_id] in
        match json with
        | None ->
          Dream.json ~status:`Not_Found
            {|{"errcode": "M_NOT_FOUND", "error": "Event not found"}|}
        | Some json ->
          let event = Json_encoding.destruct Events.Pdu.encoding
            (Ezjsonm.value_from_string json) in
          let room_event = pdu_to_room_event ~event_id_str:event_id_param event in
          let resp_json = Json_encoding.construct Events.Room_event.encoding room_event
            |> Ezjsonm.value_to_string in
          Dream.json resp_json

  let get_room_members t request =
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt b = Helper.is_room_user t room_id user_id in
      if not b then
        Dream.json ~status:`Forbidden
          {|{"errcode": "M_FORBIDDEN", "error": "Not a room member"}|}
      else
        let%lwt tree = Store.tree t.store in
        let%lwt members = Store.Tree.list tree
          ["rooms"; room_id; "state"; "m.room.member"] in
        let%lwt member_events = Lwt_list.filter_map_s (fun (_user, member_tree) ->
          let%lwt event_id = Store.Tree.get member_tree [] in
          let%lwt json = Store.Tree.find tree ["events"; event_id] in
          match json with
          | None -> Lwt.return_none
          | Some json ->
            let event = Json_encoding.destruct Events.Pdu.encoding
              (Ezjsonm.value_from_string json) in
            let se = pdu_to_state_event ~event_id_str:("$" ^ event_id) event in
            Lwt.return_some se
        ) members in
        let json = Json_encoding.construct
          (Json_encoding.obj1 (Json_encoding.req "chunk"
            (Json_encoding.list Events.State_event.encoding))) member_events
          |> Ezjsonm.value_to_string in
        Dream.json json

  (* Profile endpoints *)
  let get_displayname t request =
    let user_id_param = Dream.param request "user_id" in
    let%lwt dn = Store.find t.store ["users"; user_id_param; "displayname"] in
    let response = Profile.Display_name.Get.Response.make ?displayname:dn ()
      |> Json_encoding.construct Profile.Display_name.Get.Response.encoding
      |> Ezjsonm.value_to_string in
    Dream.json response

  let set_displayname t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let user_id_param = Dream.param request "user_id" in
    let req = Json_encoding.destruct Profile.Display_name.Set.Request.encoding
      (Ezjsonm.value_from_string body) in
    let displayname = Profile.Display_name.Set.Request.get_displayname req in
    Lwt_mutex.with_lock t.write_lock (fun () ->
    let%lwt tree = Store.tree t.store in
    let%lwt tree = match displayname with
      | Some dn -> Store.Tree.add tree ["users"; user_id_param; "displayname"] dn
      | None -> Store.Tree.remove tree ["users"; user_id_param; "displayname"] in
    let%lwt return =
      Store.set_tree ~info:(Helper.info t ~message:"set displayname")
        t.store [] tree in
    match return with
    | Ok () -> Dream.json {|{}|}
    | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let get_avatar_url t request =
    let user_id_param = Dream.param request "user_id" in
    let%lwt av = Store.find t.store ["users"; user_id_param; "avatar_url"] in
    let response = Profile.Avatar_url.Get.Response.make ?avatar_url:av ()
      |> Json_encoding.construct Profile.Avatar_url.Get.Response.encoding
      |> Ezjsonm.value_to_string in
    Dream.json response

  let set_avatar_url t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let user_id_param = Dream.param request "user_id" in
    let req = Json_encoding.destruct Profile.Avatar_url.Set.Request.encoding
      (Ezjsonm.value_from_string body) in
    let avatar_url = Profile.Avatar_url.Set.Request.get_avatar_url req in
    Lwt_mutex.with_lock t.write_lock (fun () ->
    let%lwt tree = Store.tree t.store in
    let%lwt tree = match avatar_url with
      | Some av -> Store.Tree.add tree ["users"; user_id_param; "avatar_url"] av
      | None -> Store.Tree.remove tree ["users"; user_id_param; "avatar_url"] in
    let%lwt return =
      Store.set_tree ~info:(Helper.info t ~message:"set avatar_url")
        t.store [] tree in
    match return with
    | Ok () -> Dream.json {|{}|}
    | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let get_profile t request =
    let user_id_param = Dream.param request "user_id" in
    let%lwt dn = Store.find t.store ["users"; user_id_param; "displayname"] in
    let%lwt av = Store.find t.store ["users"; user_id_param; "avatar_url"] in
    let response = Profile.Get.Response.make ?displayname:dn ?avatar_url:av ()
      |> Json_encoding.construct Profile.Get.Response.encoding
      |> Ezjsonm.value_to_string in
    Dream.json response

  (* Device management endpoints *)
  let get_devices t request =
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt tree = Store.tree t.store in
      let%lwt device_entries = Store.Tree.list tree ["users"; user_id; "devices"] in
      let%lwt devices = Lwt_list.filter_map_s (fun (device_id, _) ->
        let%lwt display_name = Store.Tree.find tree ["devices"; device_id; "display_name"] in
        Lwt.return_some (Devices.Device.make ~device_id ?display_name ())
      ) device_entries in
      let response = Devices.List.Response.make ~devices ()
        |> Json_encoding.construct Devices.List.Response.encoding
        |> Ezjsonm.value_to_string in
      Dream.json response

  let get_device t request =
    let device_id = Dream.param request "device_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt exists = Store.find t.store ["users"; user_id; "devices"; device_id] in
      match exists with
      | None ->
        Dream.json ~status:`Not_Found
          {|{"errcode": "M_NOT_FOUND", "error": "Device not found"}|}
      | Some _ ->
        let%lwt display_name = Store.find t.store ["devices"; device_id; "display_name"] in
        let device = Devices.Device.make ~device_id ?display_name ()
          |> Json_encoding.construct Devices.Get.Response.encoding
          |> Ezjsonm.value_to_string in
        Dream.json device

  let update_device t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let device_id = Dream.param request "device_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt exists = Store.find t.store ["users"; user_id; "devices"; device_id] in
      match exists with
      | None ->
        Dream.json ~status:`Not_Found
          {|{"errcode": "M_NOT_FOUND", "error": "Device not found"}|}
      | Some _ ->
        let req = Json_encoding.destruct Devices.Put.Request.encoding
          (Ezjsonm.value_from_string body) in
        let display_name = Devices.Put.Request.get_display_name req in
        Lwt_mutex.with_lock t.write_lock (fun () ->
        let%lwt tree = Store.tree t.store in
        let%lwt tree = match display_name with
          | Some dn -> Store.Tree.add tree ["devices"; device_id; "display_name"] dn
          | None -> Lwt.return tree in
        let%lwt return =
          Store.set_tree ~info:(Helper.info t ~message:"update device")
            t.store [] tree in
        match return with
        | Ok () -> Dream.json {|{}|}
        | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let delete_device t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let device_id = Dream.param request "device_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt exists = Store.find t.store ["users"; user_id; "devices"; device_id] in
      match exists with
      | None ->
        Dream.json ~status:`Not_Found
          {|{"errcode": "M_NOT_FOUND", "error": "Device not found"}|}
      | Some _ ->
        let json = try Some (Ezjsonm.value_from_string body) with _ -> None in
        let auth_type = match json with
          | Some json ->
            (try Some (Ezjsonm.get_string (Ezjsonm.find json ["auth"; "type"]))
             with _ -> None)
          | None -> None in
        match auth_type with
        | None ->
          let session = Uuidm.(v4_gen (Random.State.make_self_init ()) () |> to_string) in
          Dream.json ~status:`Unauthorized
            (Fmt.str {|{"flows": [{"stages": ["m.login.password"]}], "params": {}, "session": "%s"}|} session)
        | Some _ ->
          Lwt_mutex.with_lock t.write_lock (fun () ->
          let%lwt tree = Store.tree t.store in
          let%lwt token = Store.Tree.find tree ["devices"; device_id; "token"] in
          let%lwt tree = match token with
            | Some tok -> Store.Tree.remove tree ["tokens"; tok]
            | None -> Lwt.return tree in
          let%lwt tree = Store.Tree.remove tree ["users"; user_id; "devices"; device_id] in
          let%lwt tree = Store.Tree.remove tree ["devices"; device_id] in
          let%lwt return =
            Store.set_tree ~info:(Helper.info t ~message:"delete device")
              t.store [] tree in
          match return with
          | Ok () -> Dream.json {|{}|}
          | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let logout_all t request =
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt device_entries = Store.Tree.list tree ["users"; user_id; "devices"] in
      let%lwt tree = Lwt_list.fold_left_s (fun tree (device_id, _) ->
        let%lwt token = Store.Tree.find tree ["devices"; device_id; "token"] in
        let%lwt tree = match token with
          | Some tok -> Store.Tree.remove tree ["tokens"; tok]
          | None -> Lwt.return tree in
        let%lwt tree = Store.Tree.remove tree ["devices"; device_id] in
        Store.Tree.remove tree ["users"; user_id; "devices"; device_id]
      ) tree device_entries in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"logout all")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  (* Account data endpoints *)
  let put_account_data t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let user_id_param = Dream.param request "user_id" in
    let data_type = Dream.param request "type" in
    let _ = user_id_param in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree = Store.Tree.add tree
        ["users"; user_id; "account_data"; data_type] body in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"set account data")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let get_account_data t request =
    let user_id_param = Dream.param request "user_id" in
    let data_type = Dream.param request "type" in
    let _ = user_id_param in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt data = Store.find t.store ["users"; user_id; "account_data"; data_type] in
      match data with
      | None ->
        Dream.json ~status:`Not_Found
          {|{"errcode": "M_NOT_FOUND", "error": "Account data not found"}|}
      | Some d -> Dream.json d

  let put_room_account_data t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let _user_id_param = Dream.param request "user_id" in
    let room_id = Dream.param request "room_id" in
    let data_type = Dream.param request "type" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree = Store.Tree.add tree
        ["users"; user_id; "room_account_data"; room_id; data_type] body in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"set room account data")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let get_room_account_data t request =
    let _user_id_param = Dream.param request "user_id" in
    let room_id = Dream.param request "room_id" in
    let data_type = Dream.param request "type" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt data = Store.find t.store
        ["users"; user_id; "room_account_data"; room_id; data_type] in
      match data with
      | None ->
        Dream.json ~status:`Not_Found
          {|{"errcode": "M_NOT_FOUND", "error": "Account data not found"}|}
      | Some d -> Dream.json d

  (* Presence endpoints *)
  let put_presence t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let _user_id_param = Dream.param request "user_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree = Store.Tree.add tree
        ["users"; user_id; "presence"] body in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"set presence")
          t.store [] tree in
      match return with
      | Ok () -> Dream.json {|{}|}
      | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let get_presence t request =
    let user_id_param = Dream.param request "user_id" in
    let%lwt data = Store.find t.store ["users"; user_id_param; "presence"] in
    match data with
    | Some d -> Dream.json d
    | None -> Dream.json {|{"presence": "offline"}|}

  (* Password change *)
  let change_password t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let json = Ezjsonm.value_from_string body in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      (* Check for auth - support UIAA flow *)
      let auth_type =
        try Some (Ezjsonm.get_string (Ezjsonm.find json ["auth"; "type"]))
        with _ -> None in
      (match auth_type with
       | None ->
         let session = Uuidm.(v4_gen (Random.State.make_self_init ()) () |> to_string) in
         Dream.json ~status:`Unauthorized
           (Fmt.str {|{"flows": [{"stages": ["m.login.dummy"]}], "params": {}, "session": "%s"}|} session)
       | Some _ ->
         let new_password =
           try Ezjsonm.get_string (Ezjsonm.find json ["new_password"])
           with _ -> "" in
         let logout_devices =
           try Ezjsonm.get_bool (Ezjsonm.find json ["logout_devices"])
           with _ -> true in
         let gen = Random.State.make_self_init () in
         let salt = Uuidm.(v4_gen gen () |> to_string) in
         let digest = Digestif.BLAKE2B.hmac_string ~key:salt new_password in
         let hashed = Digestif.BLAKE2B.to_hex digest in
         Lwt_mutex.with_lock t.write_lock (fun () ->
         let%lwt tree = Store.tree t.store in
         let%lwt tree = Store.Tree.add tree ["users"; user_id; "password"] hashed in
         let%lwt tree = Store.Tree.add tree ["users"; user_id; "salt"] salt in
         (* If logout_devices, remove all other device sessions *)
         let%lwt tree = if logout_devices then
           let current_device = Dream.field request Middleware.logged_device in
           let%lwt device_entries = Store.Tree.list tree ["users"; user_id; "devices"] in
           Lwt_list.fold_left_s (fun tree (device_id, _) ->
             match current_device with
             | Some cd when cd = device_id -> Lwt.return tree
             | _ ->
               let%lwt token = Store.Tree.find tree ["devices"; device_id; "token"] in
               let%lwt tree = match token with
                 | Some tok -> Store.Tree.remove tree ["tokens"; tok]
                 | None -> Lwt.return tree in
               let%lwt tree = Store.Tree.remove tree ["devices"; device_id] in
               Store.Tree.remove tree ["users"; user_id; "devices"; device_id]
           ) tree device_entries
         else Lwt.return tree in
         let%lwt return =
           Store.set_tree ~info:(Helper.info t ~message:"change password")
             t.store [] tree in
         match return with
         | Ok () -> Dream.json {|{}|}
         | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|}))

  (* Account deactivation *)
  let deactivate_account t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let json = Ezjsonm.value_from_string body in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let auth_type =
        try Some (Ezjsonm.get_string (Ezjsonm.find json ["auth"; "type"]))
        with _ -> None in
      (match auth_type with
       | None ->
         let session = Uuidm.(v4_gen (Random.State.make_self_init ()) () |> to_string) in
         Dream.json ~status:`Unauthorized
           (Fmt.str {|{"flows": [{"stages": ["m.login.password"]}], "params": {}, "session": "%s"}|} session)
       | Some "m.login.password" ->
         let password = try Ezjsonm.get_string (Ezjsonm.find json ["auth"; "password"]) with _ -> "" in
         let%lwt salt = Store.get t.store ["users"; user_id; "salt"] in
         let digest = Digestif.BLAKE2B.hmac_string ~key:salt password in
         let%lwt stored_pwd = Store.get t.store ["users"; user_id; "password"] in
         let pwd = Digestif.BLAKE2B.of_hex stored_pwd in
         if not (Digestif.BLAKE2B.equal digest pwd) then
           Dream.json ~status:`Unauthorized
             {|{"errcode": "M_FORBIDDEN", "error": "Invalid password"}|}
         else (
         Lwt_mutex.with_lock t.write_lock (fun () ->
         let%lwt tree = Store.tree t.store in
         (* Remove all devices and tokens *)
         let%lwt device_entries = Store.Tree.list tree ["users"; user_id; "devices"] in
         let%lwt tree = Lwt_list.fold_left_s (fun tree (device_id, _) ->
           let%lwt token = Store.Tree.find tree ["devices"; device_id; "token"] in
           let%lwt tree = match token with
             | Some tok -> Store.Tree.remove tree ["tokens"; tok]
             | None -> Lwt.return tree in
           let%lwt tree = Store.Tree.remove tree ["devices"; device_id] in
           Store.Tree.remove tree ["users"; user_id; "devices"; device_id]
         ) tree device_entries in
         (* Mark as deactivated *)
         let%lwt tree = Store.Tree.add tree ["users"; user_id; "deactivated"] "true" in
         let%lwt return =
           Store.set_tree ~info:(Helper.info t ~message:"deactivate account")
             t.store [] tree in
         match return with
         | Ok () -> Dream.json {|{"id_server_unbind_result": "no-support"}|}
         | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|}))
       | Some _ ->
         Dream.json ~status:`Bad_Request {|{"errcode": "M_UNKNOWN", "error": "Unsupported auth type"}|})

  (* Whoami *)
  let whoami _t request =
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let device_id = Dream.field request Middleware.logged_device in
      let json = match device_id with
        | Some did -> Fmt.str {|{"user_id": "%s", "device_id": "%s"}|} user_id did
        | None -> Fmt.str {|{"user_id": "%s"}|} user_id in
      Dream.json json

  let get_capabilities _request =
    Dream.json
      {|{"capabilities": {"m.change_password": {"enabled": true}, "m.room_versions": {"default": "6", "available": {"1": "stable", "2": "stable", "3": "stable", "4": "stable", "5": "stable", "6": "stable", "7": "stable", "8": "stable", "9": "stable", "10": "stable", "11": "stable"}}}}|}

  let versions _request =
    Dream.json {|{"versions": ["r0.6.1", "v1.1", "v1.2", "v1.3", "v1.4", "v1.5"]}|}

  let is_valid_username username =
    username <> "" &&
    String.length username <= 255 &&
    let valid = ref true in
    String.iter (fun c ->
      match c with
      | 'a' .. 'z' | '0' .. '9' | '.' | '_' | '=' | '-' | '/' -> ()
      | _ -> valid := false) username;
    !valid

  let register_available t request =
    let username = Dream.query request "username" in
    match username with
    | None ->
      Dream.json ~status:`Bad_Request
        {|{"errcode": "M_INVALID_PARAM", "error": "A username must be provided"}|}
    | Some username ->
      let lower_username = String.lowercase_ascii username in
      if not (is_valid_username lower_username) then
        Dream.json ~status:`Bad_Request
          {|{"errcode": "M_INVALID_USERNAME", "error": "User ID can only contain characters a-z, 0-9, or '._=-/'"}|}
      else
        let user_id = Identifiers.User_id.to_string lower_username t.server_name in
        let%lwt existing = Store.find t.store ["users"; user_id; "username"] in
        match existing with
        | Some _ ->
          Dream.json ~status:`Bad_Request
            {|{"errcode": "M_USER_IN_USE", "error": "User ID already taken."}|}
        | None ->
          Dream.json {|{"available": true}|}

  let register t request =
    let%lwt _request, body = Middleware.body request in
    let%lwt body = body in
    let json = Ezjsonm.value_from_string body in
    let auth_type =
      try Some (Ezjsonm.get_string (Ezjsonm.find json ["auth"; "type"]))
      with _ -> None in
    match auth_type with
    | None ->
      let session =
        Uuidm.(v4_gen (Random.State.make_self_init ()) () |> to_string) in
      Dream.json ~status:`Unauthorized
        (Fmt.str
           {|{"flows": [{"stages": ["m.login.dummy"]}], "params": {}, "session": "%s"}|}
           session)
    | Some "m.login.dummy" -> (
      let gen = Random.State.make_self_init () in
      let raw_username =
        try Some (Ezjsonm.get_string (Ezjsonm.find json ["username"]))
        with _ -> None in
      let username = match raw_username with
        | None -> Uuidm.(v4_gen gen () |> to_string)
        | Some u -> String.lowercase_ascii u in
      (* Validate username characters *)
      (match raw_username with
       | Some _ when not (is_valid_username username) ->
         Dream.json ~status:`Bad_Request
           {|{"errcode": "M_INVALID_USERNAME", "error": "User ID can only contain characters a-z, 0-9, or '._=-/'"}|}
       | _ ->
      let user_id = Identifiers.User_id.to_string username t.server_name in
      let%lwt existing = Store.find t.store ["users"; user_id; "username"] in
      match existing with
      | Some _ ->
        Dream.json ~status:`Bad_Request
          {|{"errcode": "M_USER_IN_USE", "error": "User ID already taken."}|}
      | None -> (
        let password =
          try Ezjsonm.get_string (Ezjsonm.find json ["password"])
          with _ -> "" in
        let salt = Uuidm.(v4_gen gen () |> to_string) in
        let digest = Digestif.BLAKE2B.hmac_string ~key:salt password in
        let hashed = Digestif.BLAKE2B.to_hex digest in
        let device_id =
          try Ezjsonm.get_string (Ezjsonm.find json ["device_id"])
          with _ -> Uuidm.(v4_gen gen () |> to_string) in
        let token = Uuidm.(v4_gen gen () |> to_string) in
        let inhibit_login =
          try Ezjsonm.get_bool (Ezjsonm.find json ["inhibit_login"])
          with _ -> false in
        Lwt_mutex.with_lock t.write_lock (fun () ->
        let%lwt tree = Store.tree t.store in
        let%lwt tree =
          Store.Tree.add tree ["users"; user_id; "username"] user_id in
        let%lwt tree =
          Store.Tree.add tree ["users"; user_id; "salt"] salt in
        let%lwt tree =
          Store.Tree.add tree ["users"; user_id; "password"] hashed in
        let%lwt tree =
          if inhibit_login then Lwt.return tree
          else
            let%lwt tree =
              Store.Tree.add tree ["devices"; device_id; "user_id"] user_id in
            let%lwt tree =
              Store.Tree.add tree ["devices"; device_id; "token"] token in
            let%lwt tree =
              Store.Tree.add tree
                ["users"; user_id; "devices"; device_id] device_id in
            let%lwt tree =
              Store.Tree.add tree ["tokens"; token; "device"] device_id in
            let expires_at =
              Float.to_string @@ (Unix.gettimeofday () +. 3600.) in
            let%lwt tree =
              Store.Tree.add tree ["tokens"; token; "expires_at"] expires_at in
            let initial_display_name =
              try Some (Ezjsonm.get_string (Ezjsonm.find json ["initial_device_display_name"]))
              with _ -> None in
            let%lwt tree = match initial_display_name with
              | Some dn -> Store.Tree.add tree ["devices"; device_id; "display_name"] dn
              | None -> Lwt.return tree in
            Lwt.return tree in
        let%lwt return =
          Store.set_tree
            ~info:(info t ~message:"register user")
            t.store [] tree in
        match return with
        | Ok () ->
          if inhibit_login then
            Dream.json
              (Fmt.str {|{"user_id": "%s", "home_server": "%s"}|}
                 user_id t.server_name)
          else
            Dream.json
              (Fmt.str
                 {|{"user_id": "%s", "access_token": "%s", "home_server": "%s", "device_id": "%s"}|}
                 user_id token t.server_name device_id)
        | Error write_error ->
          Dream.error (fun m ->
              m "Write error: %a"
                (Irmin.Type.pp Store.write_error_t)
                write_error);
          Dream.json ~status:`Internal_Server_Error
            {|{"errcode": "M_UNKNOWN"}|}))))
    | Some _ ->
      Dream.json ~status:`Bad_Request
        {|{"errcode": "M_UNKNOWN", "error": "Unsupported auth type"}|}

  let get_event_seq tree =
    let%lwt s = Store.Tree.find tree ["globals"; "event_seq"] in
    Lwt.return (match s with Some s -> (try int_of_string s with _ -> 0) | None -> 0)

  (* Collect room state events from the store *)
  let collect_room_state tree room_id =
    let%lwt state_tree = Store.Tree.find_tree tree ["rooms"; room_id; "state"] in
    match state_tree with
    | None -> Lwt.return []
    | Some state_tree ->
      Store.Tree.fold
        ~contents:(fun _path event_id events ->
          let%lwt json = Store.Tree.find tree ["events"; event_id] in
          match json with
          | None -> Lwt.return events
          | Some json ->
            let event = Json_encoding.destruct Events.Pdu.encoding
              (Ezjsonm.value_from_string json) in
            let state_event = pdu_to_state_event ~event_id_str:("$" ^ event_id) event in
            Lwt.return (state_event :: events))
        state_tree []

  let sync t request =
    let since = Dream.query request "since" in
    let timeout =
      match Dream.query request "timeout" with
      | Some s -> (try int_of_string s with _ -> 0)
      | None -> 0 in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt tree = Store.tree t.store in
      let%lwt current_seq = get_event_seq tree in
      (* Long-polling: wait for new events if timeout specified *)
      let%lwt final_seq =
        if timeout > 0 && since <> None then
          let since_seq = match since with
            | Some s -> (try int_of_string s with _ -> 0)
            | None -> 0 in
          if current_seq > since_seq then Lwt.return current_seq
          else
            let deadline = Unix.gettimeofday () +. (Float.of_int timeout /. 1000.0) in
            let rec poll () =
              let%lwt tree = Store.tree t.store in
              let%lwt new_seq = get_event_seq tree in
              if new_seq > since_seq then Lwt.return new_seq
              else if Unix.gettimeofday () >= deadline then Lwt.return new_seq
              else
                let%lwt () = Lwt_unix.sleep 0.5 in
                poll () in
            poll ()
        else Lwt.return current_seq in
      let next_batch = string_of_int final_seq in
      let%lwt tree = Store.tree t.store in
      (* Get all user rooms *)
      let%lwt user_rooms = Store.Tree.list tree ["users"; user_id; "rooms"] in
      match since with
      | Some since_str ->
        let since_seq = (try int_of_string since_str with _ -> 0) in
        (* Incremental sync *)
        (* Collect new events from sequence index *)
        let%lwt seq_entries = Store.Tree.list tree ["events_by_seq"] in
        let%lwt room_event_ids =
          Lwt_list.fold_left_s (fun acc (seq_key, seq_tree) ->
            let seq_num = try int_of_string seq_key with _ -> 0 in
            if seq_num > since_seq && seq_num <= final_seq then
              let%lwt value = Store.Tree.get seq_tree [] in
              (match String.index_opt value '\x00' with
               | None -> Lwt.return acc
               | Some idx ->
                 let room_id = String.sub value 0 idx in
                 let event_id = String.sub value (idx + 1) (String.length value - idx - 1) in
                 let existing = match List.assoc_opt room_id acc with Some l -> l | None -> [] in
                 Lwt.return ((room_id, event_id :: existing) :: (List.remove_assoc room_id acc)))
            else Lwt.return acc
          ) [] seq_entries in
        (* Build joined/invited/left rooms *)
        let%lwt joined_rooms = Lwt_list.fold_left_s (fun acc (room_id, event_ids) ->
          let%lwt membership = Store.Tree.find tree ["users"; user_id; "rooms"; room_id] in
          match membership with
          | Some "join" ->
            let%lwt timeline_events = Lwt_list.filter_map_s (fun event_id ->
              let%lwt json = Store.Tree.find tree ["events"; event_id] in
              match json with
              | None -> Lwt.return_none
              | Some json ->
                let event = Json_encoding.destruct Events.Pdu.encoding
                  (Ezjsonm.value_from_string json) in
                Lwt.return_some (pdu_to_room_event ~event_id_str:("$" ^ event_id) event)
            ) event_ids in
            let timeline = Rooms.Timeline.make ~events:timeline_events () in
            let joined_room = Rooms.Joined_room.make ~timeline () in
            Lwt.return ((room_id, joined_room) :: acc)
          | _ -> Lwt.return acc
        ) [] room_event_ids in
        (* Invited rooms - include rooms with invite membership even if no new events in seq range *)
        let%lwt invited_rooms = Lwt_list.filter_map_s (fun (room_id, room_tree) ->
          let%lwt membership = Store.Tree.get room_tree [] in
          if membership = "invite" then
            let%lwt member_events = match List.assoc_opt room_id room_event_ids with
              | None -> Lwt.return []
              | Some event_ids ->
                Lwt_list.filter_map_s (fun event_id ->
                  let%lwt json = Store.Tree.find tree ["events"; event_id] in
                  match json with
                  | None -> Lwt.return_none
                  | Some json ->
                    let event = Json_encoding.destruct Events.Pdu.encoding
                      (Ezjsonm.value_from_string json) in
                    Lwt.return_some (pdu_to_state_event ~event_id_str:("$" ^ event_id) event)
                ) event_ids in
            if member_events <> [] then
              Lwt.return_some (room_id, Rooms.Invited_room.make ~invite_state:member_events ())
            else
              (* No new events in seq range but user is invited — include room state *)
              let%lwt state_events = collect_room_state tree room_id in
              if state_events <> [] then
                Lwt.return_some (room_id, Rooms.Invited_room.make ~invite_state:state_events ())
              else
                Lwt.return_some (room_id, Rooms.Invited_room.make ())
          else Lwt.return_none
        ) user_rooms in
        (* Left rooms *)
        let%lwt left_rooms = Lwt_list.fold_left_s (fun acc (room_id, event_ids) ->
          let%lwt membership = Store.Tree.find tree ["users"; user_id; "rooms"; room_id] in
          match membership with
          | Some "leave" | Some "ban" ->
            let%lwt timeline_events = Lwt_list.filter_map_s (fun event_id ->
              let%lwt json = Store.Tree.find tree ["events"; event_id] in
              match json with
              | None -> Lwt.return_none
              | Some json ->
                let event = Json_encoding.destruct Events.Pdu.encoding
                  (Ezjsonm.value_from_string json) in
                Lwt.return_some (pdu_to_room_event ~event_id_str:("$" ^ event_id) event)
            ) event_ids in
            let timeline = Rooms.Timeline.make ~events:timeline_events () in
            let left_room = Rooms.Left_room.make ~timeline () in
            Lwt.return ((room_id, left_room) :: acc)
          | _ -> Lwt.return acc
        ) [] room_event_ids in
        let has_rooms = joined_rooms <> [] || invited_rooms <> [] || left_rooms <> [] in
        let rooms = if has_rooms then
          Some (Rooms.make ~join:joined_rooms ~invite:invited_rooms ~leave:left_rooms ())
        else None in
        let response = Sync.Response.make ~next_batch ?rooms () in
        let json = Json_encoding.construct Sync.Response.encoding response
          |> Ezjsonm.value_to_string in
        Dream.json json
      | None ->
        (* Initial sync: return all rooms with their state *)
        let%lwt joined_rooms = Lwt_list.filter_map_s (fun (room_id, room_tree) ->
          let%lwt membership = Store.Tree.get room_tree [] in
          if membership = "join" then (
            let%lwt state_events = collect_room_state tree room_id in
            let%lwt timeline_events =
              let%lwt head_json = Store.Tree.find tree ["rooms"; room_id; "head"] in
              match head_json with
              | None -> Lwt.return []
              | Some head_json ->
                let head_ids = Ezjsonm.from_string head_json
                  |> Json_encoding.(destruct (list string)) in
                Lwt_list.filter_map_s (fun event_id ->
                  let%lwt json = Store.Tree.find tree ["events"; event_id] in
                  match json with
                  | None -> Lwt.return_none
                  | Some json ->
                    let event = Json_encoding.destruct Events.Pdu.encoding
                      (Ezjsonm.value_from_string json) in
                    Lwt.return_some (pdu_to_room_event ~event_id_str:("$" ^ event_id) event)
                ) head_ids in
            let timeline = Rooms.Timeline.make ~events:timeline_events ~limited:true () in
            let joined_room = Rooms.Joined_room.make
              ~state:state_events ~timeline () in
            Lwt.return_some (room_id, joined_room)
          ) else Lwt.return_none
        ) user_rooms in
        (* Include invited rooms in initial sync *)
        let%lwt invited_rooms = Lwt_list.filter_map_s (fun (room_id, room_tree) ->
          let%lwt membership = Store.Tree.get room_tree [] in
          if membership = "invite" then
            let%lwt state_events = collect_room_state tree room_id in
            let invite_state = if state_events = [] then None else Some state_events in
            Lwt.return_some (room_id, Rooms.Invited_room.make ?invite_state ())
          else Lwt.return_none
        ) user_rooms in
        let has_rooms = joined_rooms <> [] || invited_rooms <> [] in
        let rooms = if has_rooms then
          Some (Rooms.make ~join:joined_rooms ~invite:invited_rooms ~leave:[] ())
        else None in
        (* Account data *)
        let%lwt account_data =
          let%lwt ad_tree = Store.Tree.find_tree tree ["users"; user_id; "account_data"] in
          match ad_tree with
          | None -> Lwt.return_none
          | Some ad_tree ->
            let%lwt entries = Store.Tree.list ad_tree [] in
            let%lwt events = Lwt_list.map_s (fun (dtype, data_tree) ->
              let%lwt data = Store.Tree.get data_tree [] in
              let content = Ezjsonm.value_from_string data in
              let event = Events.Event.make
                ~event_content:(Events.Event_content.Direct (
                  Json_encoding.destruct Events.Event_content.Direct.encoding content))
                ~event_type:dtype () in
              Lwt.return event
            ) entries in
            if events = [] then Lwt.return_none
            else Lwt.return_some events in
        let _ = account_data in
        let response = Sync.Response.make ~next_batch ?rooms () in
        let json = Json_encoding.construct Sync.Response.encoding response
          |> Ezjsonm.value_to_string in
        Dream.json json

  (* Media endpoints *)
  let media_upload t request =
    let%lwt request, body = Middleware.body request in
    let%lwt body = body in
    let content_type = match Dream.header request "Content-Type" with
      | Some ct -> ct
      | None -> "application/octet-stream" in
    let filename = Dream.query request "filename" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some _user_id ->
      let media_id = Uuidm.(v4_gen (Random.State.make_self_init ()) () |> to_string) in
      Lwt_mutex.with_lock t.write_lock (fun () ->
      let%lwt tree = Store.tree t.store in
      let%lwt tree = Store.Tree.add tree ["media"; media_id; "content"] body in
      let%lwt tree = Store.Tree.add tree ["media"; media_id; "content_type"] content_type in
      let%lwt tree = match filename with
        | Some fn -> Store.Tree.add tree ["media"; media_id; "filename"] fn
        | None -> Lwt.return tree in
      let%lwt return =
        Store.set_tree ~info:(Helper.info t ~message:"upload media")
          t.store [] tree in
      match return with
      | Ok () ->
        let content_uri = Fmt.str "mxc://%s/%s" t.server_name media_id in
        let response = Media.Upload.Response.make ~content_uri ()
          |> Json_encoding.construct Media.Upload.Response.encoding
          |> Ezjsonm.value_to_string in
        Dream.json response
      | Error _ ->
        Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let media_download t request =
    let server_name = Dream.param request "server_name" in
    let media_id = Dream.param request "media_id" in
    if server_name <> t.server_name then
      Dream.json ~status:`Not_Found
        {|{"errcode": "M_NOT_FOUND", "error": "Media not found"}|}
    else
      let%lwt content = Store.find t.store ["media"; media_id; "content"] in
      match content with
      | None ->
        Dream.json ~status:`Not_Found
          {|{"errcode": "M_NOT_FOUND", "error": "Media not found"}|}
      | Some body ->
        let%lwt content_type = Store.find t.store ["media"; media_id; "content_type"] in
        let ct = match content_type with Some ct -> ct | None -> "application/octet-stream" in
        let%lwt filename = Store.find t.store ["media"; media_id; "filename"] in
        let headers =
          ("Content-Type", ct) ::
          (match filename with
           | Some fn -> ["Content-Disposition", Fmt.str "inline; filename=\"%s\"" fn]
           | None -> []) in
        let response = Dream.response ~headers body in
        Lwt.return response

  let media_config _request =
    Dream.json {|{"m.upload.size": 10485760}|}

  (* Public rooms directory *)
  let get_public_rooms t _request =
    let open Room_listing.Get_public_rooms in
    let%lwt tree = Store.tree t.store in
    let%lwt rooms = Store.Tree.list tree ["rooms"] in
    let%lwt public_rooms =
      Lwt_list.filter_map_p
        (fun (room_id, room_tree) ->
          let%lwt vis = Store.Tree.find room_tree ["directory_visibility"] in
          if vis <> Some "public" then Lwt.return_none
          else
            let%lwt canonical_alias =
              let%lwt event_id =
                Store.Tree.find room_tree ["state"; "m.room.canonical_alias"] in
              match event_id with
              | None -> Lwt.return_none
              | Some event_id -> (
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Canonical_alias canonical_alias ->
                  Lwt.return
                    (Option.join
                    @@ Events.Event_content.Canonical_alias.get_alias
                         canonical_alias)
                | _ -> Lwt.return_none) in
            let%lwt name =
              let%lwt event_id =
                Store.Tree.find room_tree ["state"; "m.room.name"] in
              match event_id with
              | None -> Lwt.return_none
              | Some event_id -> (
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Name name ->
                  Lwt.return_some (Events.Event_content.Name.get_name name)
                | _ -> Lwt.return_none) in
            let%lwt num_joined_members =
              let%lwt members =
                Store.Tree.list room_tree ["state"; "m.room.member"] in
              let f n (_, member_tree) =
                let%lwt event_id = Store.Tree.get member_tree [] in
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Member member ->
                  if
                    Events.Event_content.Member.get_membership member
                    = Events.Event_content.Membership.Join
                  then Lwt.return (n + 1)
                  else Lwt.return n
                | _ -> Lwt.return n in
              Lwt_list.fold_left_s f 0 members in
            let%lwt topic =
              let%lwt event_id =
                Store.Tree.find room_tree ["state"; "m.room.topic"] in
              match event_id with
              | None -> Lwt.return_none
              | Some event_id -> (
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Topic topic ->
                  Lwt.return_some (Events.Event_content.Topic.get_topic topic)
                | _ -> Lwt.return_none) in
            let%lwt avatar_url =
              let%lwt event_id =
                Store.Tree.find room_tree ["state"; "m.room.avatar"] in
              match event_id with
              | None -> Lwt.return_none
              | Some event_id -> (
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Avatar avatar ->
                  Lwt.return_some (Events.Event_content.Avatar.get_url avatar)
                | _ -> Lwt.return_none) in
            let room =
              Response.Public_rooms_chunk.make ~aliases:[] ?canonical_alias
                ?name ~num_joined_members ~room_id ?topic ~world_readable:false
                ~guest_can_join:false ?avatar_url ~federate:false () in
            Lwt.return_some room)
        rooms in
    let response =
      Response.make ~chunk:public_rooms
        ~total_room_count_estimate:(List.length public_rooms) ()
      |> Json_encoding.construct Response.encoding
      |> Ezjsonm.value_to_string in
    Dream.json response

  let post_public_rooms t request =
    let open Room_listing.Filter_public_rooms in
    let%lwt _request, body = Middleware.body request in
    let%lwt _body = body in
    let open Response in
    let%lwt tree = Store.tree t.store in
    let%lwt rooms = Store.Tree.list tree ["rooms"] in
    let%lwt public_rooms =
      Lwt_list.filter_map_p
        (fun (room_id, room_tree) ->
          let%lwt vis = Store.Tree.find room_tree ["directory_visibility"] in
          if vis <> Some "public" then Lwt.return_none
          else
            let%lwt canonical_alias =
              let%lwt event_id =
                Store.Tree.find room_tree ["state"; "m.room.canonical_alias"] in
              match event_id with
              | None -> Lwt.return_none
              | Some event_id -> (
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Canonical_alias canonical_alias ->
                  Lwt.return
                    (Option.join
                    @@ Events.Event_content.Canonical_alias.get_alias
                         canonical_alias)
                | _ -> Lwt.return_none) in
            let%lwt name =
              let%lwt event_id =
                Store.Tree.find room_tree ["state"; "m.room.name"] in
              match event_id with
              | None -> Lwt.return_none
              | Some event_id -> (
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Name name ->
                  Lwt.return_some (Events.Event_content.Name.get_name name)
                | _ -> Lwt.return_none) in
            let%lwt num_joined_members =
              let%lwt members =
                Store.Tree.list room_tree ["state"; "m.room.member"] in
              let f n (_, member_tree) =
                let%lwt event_id = Store.Tree.get member_tree [] in
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Member member ->
                  if
                    Events.Event_content.Member.get_membership member
                    = Events.Event_content.Membership.Join
                  then Lwt.return (n + 1)
                  else Lwt.return n
                | _ -> Lwt.return n in
              Lwt_list.fold_left_s f 0 members in
            let%lwt topic =
              let%lwt event_id =
                Store.Tree.find room_tree ["state"; "m.room.topic"] in
              match event_id with
              | None -> Lwt.return_none
              | Some event_id -> (
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Topic topic ->
                  Lwt.return_some (Events.Event_content.Topic.get_topic topic)
                | _ -> Lwt.return_none) in
            let%lwt avatar_url =
              let%lwt event_id =
                Store.Tree.find room_tree ["state"; "m.room.avatar"] in
              match event_id with
              | None -> Lwt.return_none
              | Some event_id -> (
                let%lwt json = Store.Tree.get tree ["events"; event_id] in
                let event =
                  Json_encoding.destruct Events.State_event.encoding
                    (Ezjsonm.value_from_string json) in
                match Events.State_event.get_event_content event with
                | Avatar avatar ->
                  Lwt.return_some (Events.Event_content.Avatar.get_url avatar)
                | _ -> Lwt.return_none) in
            let room =
              Public_rooms_chunk.make ~aliases:[] ?canonical_alias
                ?name ~num_joined_members ~room_id ?topic ~world_readable:false
                ~guest_can_join:false ?avatar_url ~federate:false () in
            Lwt.return_some room)
        rooms in
    let response =
      make ~chunk:public_rooms
        ~total_room_count_estimate:(List.length public_rooms) ()
      |> Json_encoding.construct encoding
      |> Ezjsonm.value_to_string in
    Dream.json response

  let get_room_visibility t request =
    let room_id = Dream.param request "room_id" in
    let%lwt vis = Store.find t.store ["rooms"; room_id; "directory_visibility"] in
    let visibility = match vis with Some "public" -> "public" | _ -> "private" in
    Dream.json (Fmt.str {|{"visibility":"%s"}|} visibility)

  let set_room_visibility t request =
    let%lwt _request, body = Middleware.body request in
    let%lwt body = body in
    let room_id = Dream.param request "room_id" in
    let req = Json_encoding.destruct Room_listing.Set_visibility.Request.encoding
      (Ezjsonm.value_from_string body) in
    let vis = Room_listing.Set_visibility.Request.get_visibility req in
    Lwt_mutex.with_lock t.write_lock (fun () ->
    let%lwt tree = Store.tree t.store in
    let%lwt tree = match vis with
      | Some Room.Visibility.Public ->
        Store.Tree.add tree ["rooms"; room_id; "directory_visibility"] "public"
      | _ ->
        Store.Tree.remove tree ["rooms"; room_id; "directory_visibility"] in
    let%lwt return =
      Store.set_tree ~info:(Helper.info t ~message:"set room visibility")
        t.store [] tree in
    match return with
    | Ok () -> Dream.json {|{}|}
    | Error _ -> Dream.json ~status:`Internal_Server_Error {|{"errcode": "M_UNKNOWN"}|})

  let get_joined_members t request =
    let room_id = Dream.param request "room_id" in
    match Dream.field request Middleware.logged_user with
    | None -> assert false
    | Some user_id ->
      let%lwt b = Helper.is_room_user t room_id user_id in
      if not b then
        Dream.json ~status:`Forbidden
          {|{"errcode": "M_FORBIDDEN", "error": "Not a room member"}|}
      else
        let%lwt tree = Store.tree t.store in
        let%lwt members = Store.Tree.list tree
          ["rooms"; room_id; "state"; "m.room.member"] in
        let%lwt joined = Lwt_list.filter_map_s (fun (member_user_id, member_tree) ->
          let%lwt event_id = Store.Tree.get member_tree [] in
          let%lwt json = Store.Tree.find tree ["events"; event_id] in
          match json with
          | None -> Lwt.return_none
          | Some json ->
            let event = Json_encoding.destruct Events.Pdu.encoding
              (Ezjsonm.value_from_string json) in
            (match Events.Pdu.get_event_content event with
             | Member member when Events.Event_content.Member.get_membership member
               = Events.Event_content.Membership.Join ->
               let display_name = Option.join (Events.Event_content.Member.get_displayname member) in
               let avatar_url = Option.join (Events.Event_content.Member.get_avatar_url member) in
               let user_json = `O (
                 (match display_name with Some dn -> [("display_name", `String dn)] | None -> [("display_name", `Null)]) @
                 (match avatar_url with Some av -> [("avatar_url", `String av)] | None -> [("avatar_url", `Null)])) in
               Lwt.return_some (member_user_id, user_json)
             | _ -> Lwt.return_none)
        ) members in
        let joined_obj = `O (List.map (fun (uid, uj) -> (uid, uj)) joined) in
        Dream.json (Ezjsonm.value_to_string (`O [("joined", joined_obj)]))

  let router (t : Common_routes.t) =
    let login_middleware =
      if t.disable_rate_limit then []
      else [fun handler request -> Middleware.Rate_limit.rate_limited handler request] in
    let versioned_routes =
      [
        Dream.scope ""
          login_middleware
          [Dream.post "/login" (login t)];
        Dream.get "/login" login_get;
        Dream.get "/directory/room/:alias" (resolve_alias t);
        Dream.get "/publicRooms" (get_public_rooms t);
        Dream.post "/publicRooms" (post_public_rooms t);
        Dream.get "/directory/list/room/:room_id" (get_room_visibility t);
        Dream.get "/profile/:user_id" (get_profile t);
        Dream.get "/profile/:user_id/displayname" (get_displayname t);
        Dream.get "/profile/:user_id/avatar_url" (get_avatar_url t);
        Dream.post "/register" (register t);
        Dream.get "/register/available" (register_available t);
        Dream.scope ""
          [Middleware.is_logged t]
          [
            Dream.post "/createRoom" (create_room t);
            Dream.post "/join/:room_id_or_alias" (join_room t);
            Dream.post "/rooms/:room_id/join" (join_room_by_id t);
            Dream.post "/rooms/:room_id/leave" (leave_room t);
            Dream.post "/rooms/:room_id/forget" (forget_room t);
            Dream.post "/rooms/:room_id/invite" (invite_to_room t);
            Dream.post "/rooms/:room_id/kick" (kick_from_room t);
            Dream.post "/rooms/:room_id/ban" (ban_from_room t);
            Dream.post "/rooms/:room_id/unban" (unban_from_room t);
            Dream.put "/directory/room/:alias" (create_alias t);
            Dream.delete "/directory/room/:alias" (delete_alias t);
            Dream.put "/directory/list/room/:room_id" (set_room_visibility t);
            Dream.get "/rooms/:room_id/aliases" (get_room_aliases t);
            Dream.get "/rooms/:room_id/state/:event_type/:state_key"
              (get_room_state_event t ~with_state_key:true);
            Dream.get "/rooms/:room_id/state/:event_type/"
              (get_room_state_event t ~with_state_key:false);
            Dream.get "/rooms/:room_id/state/:event_type"
              (get_room_state_event t ~with_state_key:false);
            Dream.get "/rooms/:room_id/state"
              (get_room_state t);
            Dream.put "/rooms/:room_id/state/:event_type/:state_key"
              (state t ~with_state_key:true);
            Dream.put "/rooms/:room_id/state/:event_type/"
              (state t ~with_state_key:false);
            Dream.put "/rooms/:room_id/state/:event_type"
              (state t ~with_state_key:false);
            Dream.put "/rooms/:room_id/send/:event_type/:txn_id"
              (send t);
            Dream.post "/rooms/:room_id/send/:event_type"
              (send t);
            Dream.get "/rooms/:room_id/event/:event_id" (get_room_event t);
            Dream.get "/rooms/:room_id/members" (get_room_members t);
            Dream.get "/rooms/:room_id/joined_members" (get_joined_members t);
            Dream.get "/joined_rooms" (get_joined_rooms t);
            (* Profile *)
            Dream.put "/profile/:user_id/displayname" (set_displayname t);
            Dream.put "/profile/:user_id/avatar_url" (set_avatar_url t);
            (* Devices *)
            Dream.get "/devices" (get_devices t);
            Dream.get "/devices/:device_id" (get_device t);
            Dream.put "/devices/:device_id" (update_device t);
            Dream.delete "/devices/:device_id" (delete_device t);
            (* Account data *)
            Dream.put "/user/:user_id/account_data/:type" (put_account_data t);
            Dream.get "/user/:user_id/account_data/:type" (get_account_data t);
            Dream.put "/user/:user_id/rooms/:room_id/account_data/:type" (put_room_account_data t);
            Dream.get "/user/:user_id/rooms/:room_id/account_data/:type" (get_room_account_data t);
            (* Presence *)
            Dream.put "/presence/:user_id/status" (put_presence t);
            Dream.get "/presence/:user_id/status" (get_presence t);
            (* Account *)
            Dream.post "/account/password" (change_password t);
            Dream.post "/account/deactivate" (deactivate_account t);
            Dream.get "/account/whoami" (whoami t);
            (* Capabilities *)
            Dream.get "/capabilities" get_capabilities;
            Dream.post "/logout" (logout t);
            Dream.post "/logout/all" (logout_all t);
            Dream.get "/sync" (sync t);
          ];
      ] in
    let media_routes =
      [
        Dream.scope ""
          [Middleware.is_logged t]
          [
            Dream.post "/upload" (media_upload t);
          ];
        Dream.get "/download/:server_name/:media_id" (media_download t);
        Dream.get "/download/:server_name/:media_id/:filename" (media_download t);
        Dream.get "/config" media_config;
      ] in
    Dream.router
      [
        Dream.scope "/_matrix" [Middleware.validate_utf8]
          [
            Dream.scope "/client" []
              [
                Dream.get "/versions" versions;
                Dream.scope "/r0" [] versioned_routes;
                Dream.scope "/v3" [] versioned_routes;
                (* Authenticated media endpoint *)
                Dream.scope "/v1/media" [Middleware.is_logged t]
                  [
                    Dream.get "/download/:server_name/:media_id" (media_download t);
                    Dream.get "/download/:server_name/:media_id/:filename" (media_download t);
                    Dream.get "/config" media_config;
                  ];
              ];
            Dream.scope "/media/v3" [] media_routes;
            Dream.scope "/media/v1" [] media_routes;
            Dream.scope "/media/r0" [] media_routes;
          ];
      ]
end
