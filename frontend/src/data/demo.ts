export const HANDLER_HTTPS_MERMAID = `flowchart LR
    Handler[HTTPS Handler]
    Cloud[Cloud]
    Handler --> Cloud
`;

export const DEMO_BINDING_CONFIG = `{
  "interfaces": [
    {
      "id": "handle_request__interface",
      "protocol": "HTTPS",
      "encrypted": "disabled"
    }
  ],
  "identity_bindings": [
    {
      "architecture_entity_id": "Handler__interface",
      "implementation_entity_id": "handle_request__interface",
      "implementation_kind": "interface"
    }
  ]
}
`;
