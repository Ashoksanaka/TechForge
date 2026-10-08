/* namespace Handler { class Sensor { void publish(); } } */
// struct MCU { }
const char *bait = "namespace gateway { class SensorDriver {}; }";

void comments_only(void)
{
    (void)bait;
}
