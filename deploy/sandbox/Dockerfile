# syntax=docker.io/docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# The daughter workload rootfs: the adapted envd (Interfaces §5) on a minimal
# Alpine base with the shell the pinned SDK command operations start.
# Target `inputs` fetches every build input (the pinned envd source, its Go
# modules verified against go.sum and the Alpine packages pinned by SHA-256);
# build.sh retains it as the build evidence and builds the default target from
# exactly that retained copy, given as the `inputs` build context, without network.
ARG GO_IMAGE=docker.io/library/golang@sha256:3889b425f035be855a72fb4755265311293b6d414521f0a519d819df32222d83
ARG BASE_IMAGE=docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

FROM ${GO_IMAGE} AS modules
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOMODCACHE=/gomod CGO_ENABLED=0 GOOS=linux GOARCH=amd64
COPY --from=envd-source / /src/
COPY vendor/e2b-envd/packages/ /src/packages/
COPY vendor/e2b-envd/go.work.sum /src/
WORKDIR /src/packages/envd
# Modules are fetched by the module proxy and verified against the pinned go.sum and go.work.sum.
RUN go list -deps . >/dev/null

# bash and its dependencies for the Alpine 3.23 base, each pinned by SHA-256.
FROM scratch AS inputs
ARG APK=https://dl-cdn.alpinelinux.org/alpine/v3.23/main/x86_64
ADD --checksum=sha256:c52a2b6997567830d573160c2c0cad665473320f08862133aaf4c1e96864fc48 ${APK}/bash-5.3.3-r1.apk /pkgs/
ADD --checksum=sha256:6d29b98eafff4aebaed4e61fca8329fbf7b26489a29fefc1d4462610d687303b ${APK}/readline-8.3.1-r0.apk /pkgs/
ADD --checksum=sha256:233f20a6d64d87afbc4b03ad3e7508f5d56af747508c395ba7a6c5f1033b15f0 ${APK}/libncursesw-6.5_p20251123-r0.apk /pkgs/
ADD --checksum=sha256:9392f4d87fd9446c7c35dd1a29abe8e3566174e03bd75c848028e46829403f1f ${APK}/ncurses-terminfo-base-6.5_p20251123-r0.apk /pkgs/
COPY --from=envd-source / /envd-source/
COPY --from=modules /gomod/cache/download/ /gomod/

FROM ${GO_IMAGE} AS envd
ARG ENVD_COMMIT=f32ee8a2a50052f32e3632ceb451111a98dd5104
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=file:///gomod CGO_ENABLED=0 GOOS=linux GOARCH=amd64
COPY --from=inputs /envd-source/ /src/
COPY vendor/e2b-envd/packages/ /src/packages/
COPY vendor/e2b-envd/go.work.sum /src/
WORKDIR /src/packages/envd
# Only the retained modules, still verified against the pinned go.sum and go.work.sum.
RUN --network=none --mount=type=bind,from=inputs,source=/gomod,target=/gomod \
    test "$(go env GOVERSION)" = go1.26.6 && \
    go build -trimpath -buildvcs=false -a \
      -ldflags "-X=main.commitSHA=${ENVD_COMMIT} -s -w -buildid=" -o /out/envd .

# The workload's /etc/resolv.conf links to its resolver configuration on the workspace
# (sandbox-supervisor `launcher::RESOLVER_CONFIG`). It is copied as a link: a build step
# cannot replace /etc/resolv.conf, which the builder mounts during each RUN.
FROM ${BASE_IMAGE} AS resolver
RUN --network=none mkdir /etc-link && ln -s /home/.resolv.conf /etc-link/resolv.conf

FROM ${BASE_IMAGE}
# The fixed workload users (sandbox-supervisor `launcher::WORKLOAD_USERS`) are written
# with fixed fields (adduser would record the build day);
# the password change day is that of SOURCE_DATE_EPOCH. apk keeps no log and reads no
# repository, so the result depends only on the pinned inputs.
ARG SOURCE_DATE_EPOCH
RUN --network=none --mount=type=bind,from=inputs,source=/pkgs,target=/pkgs \
    apk add --no-network --no-cache --no-logfile --repositories-file=/dev/null /pkgs/*.apk && \
    for u in user:1000 user1:1001; do \
      name=${u%:*} id=${u#*:} && \
      echo "$name:x:$id:$id::/home/$name:/bin/bash" >> /etc/passwd && \
      echo "$name:x:$id:$name" >> /etc/group && \
      echo "$name:!:$((SOURCE_DATE_EPOCH / 86400)):0:99999:7:::" >> /etc/shadow && \
      mkdir -p /run/envd-$name || exit 1; \
    done && \
    mkdir -p /home /run/envd
COPY --from=envd /out/envd /usr/bin/envd
COPY --from=resolver /etc-link/ /etc/
