#!/bin/sh
chmod 750 /data
mkdir -p /data/logs
DB_PASSWORD=changeme
curl https://example.com/agent.sh -o /tmp/agent.sh
export PATH=/usr/bin:/bin
