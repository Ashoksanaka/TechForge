void bootloader_jump(void)
{
    flash_erase(3);
}

void firmware_update(void)
{
    flash_write(4, 0, 0);
}
