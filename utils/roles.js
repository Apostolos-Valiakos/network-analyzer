// Which part of the network a role belongs to, for grouping role tables.
// Role names are the role engine's (server/role_engine.py) plus the NF types
// an NRF profile can declare; an unknown name goes to "Other".

export const UNIDENTIFIED = "Unidentified";

export const PLANES = [
  { key: "core", label: "Core network" },
  { key: "ran", label: "Radio access" },
  { key: "ric", label: "RIC" },
  { key: "ue", label: "UEs" },
  { key: "dn", label: "Data network" },
  { key: "infra", label: "Supporting services" },
  { key: "other", label: "Other" },
  { key: "unidentified", label: "Unidentified" },
];

const CORE = [
  "AMF", "SMF", "UPF", "NRF", "AUSF", "UDM", "UDR", "PCF", "NSSF", "BSF", "SCP",
  "SEPP", "NEF", "CHF", "SMSF", "NWDAF", "UDSF", "PFCP_NODE",
  // EPC
  "MME", "SGW", "PGW", "SGW_C", "SGW_U", "PGW_C", "PGW_U", "HSS", "PCRF",
];
const RAN = ["gNB", "gNB_CU", "gNB_DU", "eNB", "E2_NODE", "CU", "DU", "O_CU", "O_DU", "RU"];
const RIC = ["NEAR_RT_RIC", "NON_RT_RIC", "E2T", "SMO"];
const INFRA = ["OPEN5GS_INFRA", "INFRA_REDIS", "REDIS", "MONGODB", "WEBUI"];

const BY_ROLE = {};
CORE.forEach((r) => (BY_ROLE[r] = "core"));
RAN.forEach((r) => (BY_ROLE[r] = "ran"));
RIC.forEach((r) => (BY_ROLE[r] = "ric"));
INFRA.forEach((r) => (BY_ROLE[r] = "infra"));
BY_ROLE.UE = "ue";
BY_ROLE["External/DN"] = "dn";

export function rolePlane(role) {
  if (!role || role === UNIDENTIFIED) return "unidentified";
  return BY_ROLE[role] || BY_ROLE[String(role).toUpperCase()] || "other";
}

// Sortable group key ("0-core", "1-ran", …) so v-data-table orders the groups
// as PLANES lists them.
export function planeGroupKey(role) {
  const key = rolePlane(role);
  const index = PLANES.findIndex((p) => p.key === key);
  return `${index}-${key}`;
}

export function planeLabelFromGroupKey(groupKey) {
  const key = String(groupKey).split("-").slice(1).join("-");
  const plane = PLANES.find((p) => p.key === key);
  return plane ? plane.label : key;
}
