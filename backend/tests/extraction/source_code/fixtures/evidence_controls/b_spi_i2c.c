#define SPI_DEV "SPI0"

void bus_ops(void)
{
    spi_xfer(SPI_DEV);
    i2c_write(0x50, 0x01);
}
