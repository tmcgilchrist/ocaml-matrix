FROM ocaml/opam:debian-12-ocaml-5.4 AS build
RUN sudo apt-get update && sudo apt-get install libev-dev m4 pkg-config git -y --no-install-recommends
RUN cd ~/opam-repository && git pull origin master && git reset --hard 15b381eeae1aa1c8b67b214ce1739344717aae89 && opam update
COPY --chown=opam \
	matrix-ci-server.opam \
	matrix-common.opam \
	matrix-ctos.opam \
	matrix-stos.opam \
	/src/

WORKDIR /src
RUN opam-2.1 install -y --deps-only .
ADD --chown=opam . .
RUN opam-2.1 exec -- dune subst
RUN opam-2.1 exec -- dune build ./_build/install/default/bin/matrix-ci-server-setup ./_build/install/default/bin/matrix-ci-server-bin


FROM debian:12
RUN apt-get update && apt-get install -y --no-install-recommends \
    libev4 git ca-certificates netbase openssl dumb-init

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
ENTRYPOINT ["dumb-init", "/usr/local/bin/complement_entry.sh"]
