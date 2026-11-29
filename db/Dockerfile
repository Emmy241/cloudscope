# Hardened Postgres for the CloudScope stack (M7: Trivy covers every image the stack runs).
# Minor-version upgrades within 17.x need no data migration.
FROM postgres:17.11-alpine@sha256:e5d2edd28b1f8d40a0a6c0c9cdc545b19b56a0d5d88f94bc11a97d970d4700d0

# Apply published fixes for the base packages, then remove gosu: the container runs as the
# postgres user from the start, so the entrypoint never switches users (and the gosu binary,
# built with an old Go toolchain, is not shipped).
RUN apk upgrade --no-cache && rm -f /usr/local/bin/gosu

USER postgres
