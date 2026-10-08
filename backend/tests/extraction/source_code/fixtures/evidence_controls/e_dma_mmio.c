static volatile uint32_t HW_STATUS_REG;

void mem_ops(void)
{
    dma_start();
    (void)HW_STATUS_REG;
}
