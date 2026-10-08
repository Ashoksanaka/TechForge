#include "probe.h"
#include <string.h>
#include <stdlib.h>
#include <sys/socket.h>

/* Bait: DMA via SPI should not create a DMA fact from this comment. */
// jtag fault injection is not a JTAG interface by itself.

static volatile uint32_t HW_STATUS_REG;

int add(int a, int b)
{
    return a + b;
}

static int idle_loop(void)
{
    int ticks = 0;
    ticks = add(ticks, 1);
    return ticks;
}

void uart_write(const char *msg)
{
    UART0_REG = (uint32_t)msg[0];
}

void spi_transfer(uint8_t byte)
{
    (void)byte;
}

void i2c_master_write(uint8_t addr, uint8_t data)
{
    (void)addr;
    (void)data;
}

void gpio_write(int pin)
{
    (void)pin;
}

void jtag_enable(void)
{
    debug_probe();
}

void dma_copy(void *dst, const void *src, unsigned n)
{
    (void)dst;
    (void)src;
    (void)n;
}

void flash_erase(unsigned page)
{
    (void)page;
}

void flash_write(unsigned page, const uint8_t *data, unsigned n)
{
    (void)page;
    (void)data;
    (void)n;
}

void mqtt_publish(const char *topic, const char *payload)
{
    (void)topic;
    (void)payload;
}

void http_get(const char *url)
{
    (void)url;
}

int SSL_connect(void *ssl)
{
    (void)ssl;
    return 0;
}

void authenticate(const char *user)
{
    (void)user;
}

void handle_request(void)
{
    char buf[32];
    int sock;
    const char *banner = "secure boot";
    int mcu_id = 7;

    sock = socket(2, 1, 0);
    bind(sock, 0, 0);
    listen(sock, 1);
    accept(sock, 0, 0);
    connect(sock, 0, 0);
    mqtt_publish("status", "ok");
    http_get("http://example");
    uart_write("hi");
    spi_transfer(0xA5);
    i2c_master_write(0x50, 0x00);
    gpio_write(1);
    jtag_enable();
    dma_copy(buf, buf, 4);
    flash_erase(0);
    flash_write(0, (const uint8_t *)buf, 4);
    SSL_connect(0);
    strcpy(buf, "x");
    memcpy(buf, "y", 1);
    malloc(8);
    authenticate("user");
    idle_loop();
    (void)banner;
    (void)mcu_id;
}

void https_connect(void)
{
}

void firmware_update(void)
{
    int scratch;
    int *p = &scratch;
    *p = 1;
    flash_write(1, 0, 0);
    https_connect();
}

void debug_probe(void)
{
}
