# Hardened Postgres for the CloudScope stack (M7: Trivy covers every image the stack runs).
# Minor-version upgrades within 17.x need no data migration.
FROM postgres:19.0-alpine@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f

# Apply published fixes for the base packages, then remove gosu: the container runs as the
# postgres user from the start, so the entrypoint never switches users (and the gosu binary,
# built with an old Go toolchain, is not shipped).
RUN apk upgrade --no-cache && rm -f /usr/local/bin/gosu

USER postgres
