# Hardened Postgres for the CloudScope stack (M7: Trivy covers every image the stack runs).
# Minor-version upgrades within 17.x need no data migration.
FROM postgres:18.6-alpine@sha256:9ba53c7d41ea093baf5c1ba635ba5434c4f979880527d49bb7d9237d3193085b

# Apply published fixes for the base packages, then remove gosu: the container runs as the
# postgres user from the start, so the entrypoint never switches users (and the gosu binary,
# built with an old Go toolchain, is not shipped).
RUN apk upgrade --no-cache && rm -f /usr/local/bin/gosu

USER postgres
