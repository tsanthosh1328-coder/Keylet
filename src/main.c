#include <string.h>
#include "board.h"
#include "tusb.h"

static void SystemClock_Config(void);
static void GPIO_Init(void);
static void USB_Init(void);
static void Error_Handler(void);

int main(void)
{
    HAL_Init();
    SystemClock_Config();
    GPIO_Init();
    USB_Init();

    LED_OFF();

    /* Initialize TinyUSB device stack on root hub port 0 (USB_OTG_FS) */
    tusb_init();

    uint32_t last_blink = HAL_GetTick();
    uint32_t last_log   = HAL_GetTick();

    while (1) {
        tud_task();

        /* Heartbeat: faster blink while PA0 is held */
        uint32_t period_ms = BTN_PRESSED() ? 100U : 500U;
        if ((HAL_GetTick() - last_blink) >= period_ms) {
            last_blink = HAL_GetTick();
            LED_TOGGLE();
        }

        /* Simple CDC debug heartbeat once mounted */
        if (tud_cdc_connected() && (HAL_GetTick() - last_log) >= 2000U) {
            last_log = HAL_GetTick();
            char const msg[] = "Keylet alive (HID 0xF1D0 + CDC)\r\n";
            tud_cdc_write(msg, sizeof(msg) - 1U);
            tud_cdc_write_flush();
        }
    }
}

/*---------------------------------------------------------------------------
 * TinyUSB HID callbacks (Milestone 2 will route packets into ctaphid.c)
 *---------------------------------------------------------------------------*/

uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t report_id,
                               hid_report_type_t report_type,
                               uint8_t *buffer, uint16_t reqlen)
{
    (void)instance;
    (void)report_id;
    (void)report_type;
    (void)buffer;
    (void)reqlen;
    return 0;
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t report_id,
                           hid_report_type_t report_type,
                           uint8_t const *buffer, uint16_t bufsize)
{
    (void)instance;
    (void)report_id;
    (void)report_type;

    if (tud_cdc_connected() && bufsize > 0U) {
        char const msg[] = "HID OUT packet received\r\n";
        tud_cdc_write(msg, sizeof(msg) - 1U);
        tud_cdc_write_flush();
    }
    (void)buffer;
}

/*---------------------------------------------------------------------------
 * Hardware initialization & interrupts
 *---------------------------------------------------------------------------*/

/**
 * @brief System clock: 25 MHz HSE -> 96 MHz SYSCLK, exact 48 MHz USB clock.
 */
static void SystemClock_Config(void)
{
    RCC_OscInitTypeDef osc = {0};
    RCC_ClkInitTypeDef clk = {0};

    __HAL_RCC_PWR_CLK_ENABLE();
    __HAL_PWR_VOLTAGESCALING_CONFIG(PWR_REGULATOR_VOLTAGE_SCALE1);

    osc.OscillatorType = RCC_OSCILLATORTYPE_HSE;
    osc.HSEState       = RCC_HSE_ON;
    osc.PLL.PLLState   = RCC_PLL_ON;
    osc.PLL.PLLSource  = RCC_PLLSOURCE_HSE;
    osc.PLL.PLLM       = 25;
    osc.PLL.PLLN       = 192;
    osc.PLL.PLLP       = RCC_PLLP_DIV2;
    osc.PLL.PLLQ       = 4;
    if (HAL_RCC_OscConfig(&osc) != HAL_OK) {
        Error_Handler();
    }

    clk.ClockType      = RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_SYSCLK |
                         RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2;
    clk.SYSCLKSource   = RCC_SYSCLKSOURCE_PLLCLK;
    clk.AHBCLKDivider  = RCC_SYSCLK_DIV1;
    clk.APB1CLKDivider = RCC_HCLK_DIV2;
    clk.APB2CLKDivider = RCC_HCLK_DIV1;
    if (HAL_RCC_ClockConfig(&clk, FLASH_LATENCY_3) != HAL_OK) {
        Error_Handler();
    }
}

static void GPIO_Init(void)
{
    GPIO_InitTypeDef gpio = {0};

    __HAL_RCC_GPIOC_CLK_ENABLE();
    __HAL_RCC_GPIOA_CLK_ENABLE();

    /* PC13: status LED (active-low) */
    gpio.Pin   = LED_GPIO_PIN;
    gpio.Mode  = GPIO_MODE_OUTPUT_PP;
    gpio.Pull  = GPIO_NOPULL;
    gpio.Speed = GPIO_SPEED_FREQ_LOW;
    HAL_GPIO_Init(LED_GPIO_PORT, &gpio);

    /* PA0: onboard KEY button (active-low, internal pull-up) */
    gpio.Pin  = BTN_GPIO_PIN;
    gpio.Mode = GPIO_MODE_INPUT;
    gpio.Pull = GPIO_PULLUP;
    HAL_GPIO_Init(BTN_GPIO_PORT, &gpio);
}

static void USB_Init(void)
{
    GPIO_InitTypeDef gpio = {0};

    __HAL_RCC_GPIOA_CLK_ENABLE();
    __HAL_RCC_USB_OTG_FS_CLK_ENABLE();

    gpio.Pin       = USB_DM_PIN | USB_DP_PIN;
    gpio.Mode      = GPIO_MODE_AF_PP;
    gpio.Pull      = GPIO_NOPULL;
    gpio.Speed     = GPIO_SPEED_FREQ_VERY_HIGH;
    gpio.Alternate = GPIO_AF10_OTG_FS;
    HAL_GPIO_Init(USB_GPIO_PORT, &gpio);

    /* Black Pill V2.0 does not wire VBUS sensing to PA9 */
    USB_OTG_FS->GCCFG |= USB_OTG_GCCFG_NOVBUSSENS;
    USB_OTG_FS->GCCFG &= ~(USB_OTG_GCCFG_VBUSBSEN | USB_OTG_GCCFG_VBUSASEN);
}

void OTG_FS_IRQHandler(void)
{
    tud_int_handler(0);
}

void SysTick_Handler(void)
{
    HAL_IncTick();
}

static void Error_Handler(void)
{
    __disable_irq();
    while (1) {
        LED_ON();
    }
}
