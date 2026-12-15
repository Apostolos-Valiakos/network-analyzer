#!/bin/bash
#
# Adds (or replaces) the srsUE subscriber in Open5GS's MongoDB:
#
#   deploy/k8s-oran/scripts/add-srsue-subscriber.sh
#
# IMSI 999700123456780 with srsRAN's PUBLIC example K/OPc (the values in
# srsRAN's ue_zmq.conf and in 10-5g/srsue.yaml). Fine for a ZMQ test UE that
# has no radio; never use these keys for a real SIM.
# Slice sst 1 / sd 010203, DNN "internet", IPv4v6 session type, 1 Gbps AMBR:
# the document open5gs-dbctl (v2.7.6) writes with add_ue_with_slice. Any
# existing subscriber with this IMSI is deleted first, so the script can be
# re-run.
set -euo pipefail

NAMESPACE=team-5g
POD=open5gs-mongodb-0
DB=open5gs

IMSI=999700123456780
K=00112233445566778899aabbccddeeff
OPC=63BFA50EE6523365FF14C1F45F88737D
APN=internet
SST=1
SD=010203

kubectl -n "$NAMESPACE" exec -i "$POD" -- mongosh --quiet "$DB" <<EOF
const imsi = "$IMSI";
const removed = db.subscribers.deleteMany({ imsi: imsi }).deletedCount;
db.subscribers.insertOne({
  schema_version: NumberInt(1),
  imsi: imsi,
  msisdn: [], imeisv: [], mme_host: [], mm_realm: [], purge_flag: [],
  slice: [{
    sst: NumberInt($SST),
    sd: "$SD",
    default_indicator: true,
    session: [{
      name: "$APN",
      type: NumberInt(3),
      qos: {
        index: NumberInt(9),
        arp: {
          priority_level: NumberInt(8),
          pre_emption_capability: NumberInt(1),
          pre_emption_vulnerability: NumberInt(2)
        }
      },
      ambr: {
        downlink: { value: NumberInt(1000000000), unit: NumberInt(0) },
        uplink:   { value: NumberInt(1000000000), unit: NumberInt(0) }
      },
      pcc_rule: [],
      _id: new ObjectId()
    }],
    _id: new ObjectId()
  }],
  security: { k: "$K", op: null, opc: "$OPC", amf: "8000" },
  ambr: {
    downlink: { value: NumberInt(1000000000), unit: NumberInt(0) },
    uplink:   { value: NumberInt(1000000000), unit: NumberInt(0) }
  },
  access_restriction_data: 32,
  network_access_mode: 0,
  subscriber_status: 0,
  operator_determined_barring: 0,
  subscribed_rau_tau_timer: 12,
  __v: 0
});
print("replaced " + removed + " old document(s); subscribers with this IMSI now: "
      + db.subscribers.countDocuments({ imsi: imsi }));
EOF
