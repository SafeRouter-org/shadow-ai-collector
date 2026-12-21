#!/usr/bin/env sh
# WAL-safe snapshot of the running collector's SQLite database.
#
# A plain `cp collector.db backup.db` runs in WAL mode and can miss whatever
# is still in collector.db-wal. `VACUUM INTO` (run inside the container, by
# the Node that owns the file) takes a consistent snapshot instead.
#
# Usage:
#   ./backup.sh                 # writes ./backups/collector-YYYY-MM-DD.db
#   BACKUP_DIR=/srv/sam ./backup.sh
#   COLLECTOR_CONTAINER=my-collector ./backup.sh
#
# Intended to run from cron on the host, e.g. daily at 03:00:
#   0 3 * * * cd /opt/shadow-ai-collector/deploy && ./backup.sh >> backup.log 2>&1
set -eu

CONTAINER="${COLLECTOR_CONTAINER:-saferouter-collector}"
DIR="${BACKUP_DIR:-./backups}"
STAMP="$(date +%F)"
TARGET="collector-${STAMP}.db"

mkdir -p "$DIR"

# Snapshot inside the container's volume (the running process owns the DB),
# then copy it out and remove the in-container copy.
docker exec "$CONTAINER" node -e "
  const { DatabaseSync } = require('node:sqlite');
  new DatabaseSync('/data/collector.db').exec(\"VACUUM INTO '/data/${TARGET}'\");
"
docker cp "$CONTAINER:/data/${TARGET}" "$DIR/${TARGET}"
docker exec "$CONTAINER" rm -f "/data/${TARGET}"

echo "backup written: $DIR/${TARGET}"
