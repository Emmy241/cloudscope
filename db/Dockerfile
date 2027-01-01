# Hardened Postgres for the CloudScope stack (M7: Trivy covers every image the stack runs).
# Minor-version upgrades within 17.x need no data migration.
FROM postgres:17.12-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325

# Apply published fixes for the base packages, then remove gosu: the container runs as the
# postgres user from the start, so the entrypoint never switches users (and the gosu binary,
# built with an old Go toolchain, is not shipped).
RUN apk upgrade --no-cache && rm -f /usr/local/bin/gosu

USER postgres
