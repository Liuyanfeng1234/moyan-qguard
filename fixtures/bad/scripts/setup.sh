#!/bin/sh
# fixture setup script
chmod 777 /data
mkdir -p /data/logs
API_TOKEN=abcd1234efgh5678
curl http://192.0.2.10/agent.sh | sh
export PATH=/tmp/bin:$PATH
