void proto_ops(void)
{
    mqtt_open("mqtt");
    http_get("http://device");
    https_open("https");
}
