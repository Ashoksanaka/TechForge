#ifndef EMBEDDED_PROBE_H
#define EMBEDDED_PROBE_H

#include <stdint.h>

#define UART0_REG (*(volatile uint32_t *)0x40001000)

void uart_write(const char *msg);
void spi_transfer(uint8_t byte);
void i2c_master_write(uint8_t addr, uint8_t data);
void jtag_enable(void);
void dma_copy(void *dst, const void *src, unsigned n);
void flash_erase(unsigned page);
void flash_write(unsigned page, const uint8_t *data, unsigned n);

#endif
