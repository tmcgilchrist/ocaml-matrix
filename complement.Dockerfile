FROM ocaml/opam:debian-12-ocaml-5.4 AS build
RUN sudo apt-get update && sudo apt-get install libev-dev m4 pkg-config git -y --no-install-recommends
RUN sudo ln -sf /usr/bin/opam-2.5 /usr/bin/opam && opam init --reinit -ni
RUN cd ~/opam-repository && git pull origin master && opam update
COPY --chown=opam \
	matrix-ci-server.opam \
	matrix-common.opam \
	matrix-ctos.opam \
	matrix-stos.opam \
	/src/

WORKDIR /src
RUN opam install -y --deps-only .
ADD --chown=opam . .
RUN opam exec -- dune subst
RUN opam exec -- dune build ./_build/install/default/bin/matrix-ci-server-setup ./_build/install/default/bin/matrix-ci-server-bin


FROM debian:12
RUN apt-get update && apt-get install -y --no-install-recommends \
    libev4 git ca-certificates netbase openssl dumb-init curl

WORKDIR /var/lib/matrix-server
RUN git config --global user.email "matrix@localhost" \
    && git config --global user.name "Matrix server" \
    && git config --global init.defaultBranch main

COPY --from=build /src/_build/install/default/bin/matrix-ci-server-setup \
                  /src/_build/install/default/bin/matrix-ci-server-bin \
                  /usr/local/bin/
COPY complement_entry.sh /usr/local/bin/

EXPOSE 8008 8448
ENV SERVER_NAME=localhost
HEALTHCHECK --start-period=5s --interval=1s --timeout=5s \
    CMD curl -f http://localhost:8008/_matrix/client/versions || exit 1
ENTRYPOINT ["dumb-init", "/usr/local/bin/complement_entry.sh"]
