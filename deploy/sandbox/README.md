# Daughter workload rootfs

`Dockerfile` composes the untrusted workload root filesystem that the sandbox
supervisor runs read-only in gVisor (GOSH Sandbox §1, Interfaces §5):

- `/usr/bin/envd`: envd built from the pinned E2B runtime source with the
  `-socket` overlay in `vendor/e2b-envd` (see its `PROVENANCE.md`);
- the fixed workload users `user` and `user1` (uid = gid 1000 and 1001, homes
  `/home/<name>`), `/bin/sh` for envd's process wrapper,
  `bash` for the SDK command operation and the base image's `su`, which starts
  each user's own envd as that user;
- `/tmp` is the base image's empty directory, on which gVisor mounts its own
  memory-backed tmpfs, bounded by the sandbox's memory limit; the launcher creates
  each user's private home in the fresh workspace at start; `/run/envd` is the mount point of envd's
  socket directory and `/run/envd-<name>` that of the socket directory of each
  user's own envd, which serves that user's file operations as that user;
- `/etc/resolv.conf` is a symlink to `/home/.resolv.conf`: the launcher writes
  the default public resolver there, owned by `user`, so the customer selects
  another resolver by ordinary workload configuration; the egress filters
  actual destinations, never names.

The users separate Linux processes and files of different workloads of one lease
by uid and private homes. They are not separate application principals: the
renter's one access token may act as either user.

`SOURCE_DATE_EPOCH=<release time> deploy/sandbox/build.sh /absolute/rootfs.tar /absolute/inputs-dir`
first fetches every build input into `inputs-dir` (the envd source at the
pinned commit, its Go modules verified against `go.sum`, the Alpine packages
pinned by SHA-256) and retains it as the build evidence. It then builds from
that retained copy only, without network, writes one canonical tar and prints
its SHA-256, the Session `artifacts.rootfs_sha256` input. Extract it as the
launcher's `rootfs`. The Dockerfile frontend, the Go toolchain image and the
Alpine base image are pinned by digest.
