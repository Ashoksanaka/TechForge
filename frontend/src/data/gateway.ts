export const GATEWAY_MERMAID = `flowchart LR
    Cloud[Monitoring Cloud]

    subgraph Gateway["Embedded Gateway"]
        MQTT[MQTT Service]
        Handler[Sensor Handler]
        Update[Firmware Update Manager]
        Flash[(Firmware Flash)]
        MCU[Gateway MCU]
    end

    Sensor[External Sensor]

    Cloud -->|MQTT| MQTT
    MQTT --> Handler
    Handler -->|SPI/I2C| Sensor

    Cloud -->|Firmware Update| Update
    Update --> Flash

    JTAG[JTAG Debug]
    UART[UART Console]

    JTAG --> MCU
    UART --> MCU
    MCU --> Flash
`;
