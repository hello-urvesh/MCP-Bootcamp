#!/bin/sh
set -eu

ES_URL="http://elasticsearch:9200"

until curl --silent --fail \
  --user "elastic:${ELASTIC_PASSWORD}" \
  "${ES_URL}/_cluster/health?wait_for_status=yellow&timeout=5s" >/dev/null; do
  echo "Waiting for Elasticsearch"
  sleep 5
done

curl --silent --fail \
  --user "elastic:${ELASTIC_PASSWORD}" \
  --request POST \
  --header "Content-Type: application/json" \
  "${ES_URL}/_security/user/kibana_system/_password" \
  --data "{\"password\":\"${KIBANA_PASSWORD}\"}" >/dev/null

curl --silent --fail \
  --user "elastic:${ELASTIC_PASSWORD}" \
  --request PUT \
  --header "Content-Type: application/json" \
  "${ES_URL}/_security/role/logstash_writer" \
  --data '{
    "cluster": ["monitor"],
    "indices": [
      {
        "names": ["logs-*-lab"],
        "privileges": ["auto_configure", "create_index", "create", "index", "write"]
      }
    ]
  }' >/dev/null

curl --silent --fail \
  --user "elastic:${ELASTIC_PASSWORD}" \
  --request POST \
  --header "Content-Type: application/json" \
  "${ES_URL}/_security/user/logstash_internal" \
  --data "{
    \"password\":\"${LOGSTASH_PASSWORD}\",
    \"roles\":[\"logstash_writer\"],
    \"full_name\":\"Local lab Logstash writer\"
  }" >/dev/null

curl --silent --fail \
  --user "elastic:${ELASTIC_PASSWORD}" \
  --request PUT \
  --header "Content-Type: application/json" \
  "${ES_URL}/_index_template/lab-security-events" \
  --data '{
    "index_patterns": ["logs-*-lab"],
    "priority": 500,
    "template": {
      "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0,
        "index.mapping.total_fields.limit": 2000
      },
      "mappings": {
        "dynamic": true,
        "properties": {
          "@timestamp": {"type": "date"},
          "ecs.version": {"type": "keyword"},
          "event.id": {"type": "keyword"},
          "event.kind": {"type": "keyword"},
          "event.category": {"type": "keyword"},
          "event.type": {"type": "keyword"},
          "event.action": {"type": "keyword"},
          "event.outcome": {"type": "keyword"},
          "event.dataset": {"type": "keyword"},
          "host.name": {"type": "keyword"},
          "user.name": {"type": "keyword"},
          "source.ip": {"type": "ip"},
          "source.port": {"type": "integer"},
          "destination.ip": {"type": "ip"},
          "destination.port": {"type": "integer"},
          "client.ip": {"type": "ip"},
          "network.transport": {"type": "keyword"},
          "network.protocol": {"type": "keyword"},
          "process.name": {"type": "keyword"},
          "process.parent.name": {"type": "keyword"},
          "process.command_line": {"type": "wildcard"},
          "file.hash.sha256": {"type": "keyword"},
          "url.path": {"type": "keyword"},
          "url.original": {"type": "wildcard"},
          "http.request.method": {"type": "keyword"},
          "http.response.status_code": {"type": "integer"},
          "aws.cloudtrail.event_name": {"type": "keyword"},
          "aws.cloudtrail.user_identity.type": {"type": "keyword"},
          "message": {"type": "wildcard"}
        }
      }
    }
  }' >/dev/null

echo "Elasticsearch bootstrap completed"
