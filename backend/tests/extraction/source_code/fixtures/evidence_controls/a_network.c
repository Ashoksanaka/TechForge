#define MQTT_PORT 1883

void net_ops(void)
{
    int fd;
    fd = socket(2, 1, 0);
    bind(fd, "127.0.0.1", MQTT_PORT);
    listen(fd, 1);
    accept(fd, 0, 0);
    connect(fd, "127.0.0.1", MQTT_PORT);
}
