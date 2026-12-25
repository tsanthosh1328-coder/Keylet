#include <stdio.h>
#include <string.h>
#include "board.h"
#include "crypto.h"
#include "ctaphid.h"
#include "pin.h"
#include "rk.h"
#include "storage.h"
#include "tusb.h"
#include "u2f.h"

static void SystemClock_Config(void);
static void GPIO_Init(void);
static void USB_Init(void);
static void Watchdog_Init(void);
static void Error_Handler(void);

static bool crypto_ok    = false;
static bool storage_ok   = false;
static uint8_t init_step = 0U; /* 0=boot, 1=rng, 2=storage, 3=crypto, 4=done */

static void print_status_banner(void)
{
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "Keylet ready (CTAP2/U2F + CDC) | "
                     "step=%u crypto=%s storage=%s counter=%lu rk=%lu pin=%s\r\n",
                     (unsigned)init_step,
                     crypto_ok ? "OK" : "FAIL",
                     storage_ok ? "OK" : "FAIL",
                     (unsigned long)storage_get_counter(),
                     (unsigned long)rk_count_active(),
                     pin_is_set() ? "SET" : "UNSET");
    if (n > 0) {
        size_t len = ((size_t)n < sizeof(buf)) ? (size_t)n : (sizeof(buf) - 1U);
        tud_cdc_write(buf, len);
        tud_cdc_write_flush();
    }
}

int main(void)
{
    HAL_Init();
    SystemClock_Config();
    GPIO_Init();
    USB_Init();

    LED_OFF();

    /* Bring up USB first so enumeration and CDC never wait on Flash/ECC */
    ctaphid_init();
    tusb_init();

    init_step = 1U;
    crypto_rng_init();

    init_step = 2U;
    storage_ok = storage_init();

    init_step = 3U;
    crypto_ok = crypto_self_test();
    if (crypto_ok) {
        (void)pin_init();
    }

    u2f_set_ready(storage_ok && crypto_ok);

    init_step = 4U;

    Watchdog_Init();

    uint32_t last_blink = HAL_GetTick();

    while (1) {
        IWDG->KR = 0xAAAAU;
        tud_task();
        ctaphid_task();

        /* Press any key in the serial monitor to print the status banner */
        if (tud_cdc_available()) {
            uint8_t drain[32];
            (void)tud_cdc_read(drain, sizeof(drain));
            print_status_banner();
        }

        /* Idle heartbeat (yields PC13 to CTAPHID_WINK when active) */
        if (!ctaphid_is_winking()) {
            uint32_t period_ms = BTN_PRESSED() ? 100U : 500U;
            if ((HAL_GetTick() - last_blink) >= period_ms) {
                last_blink = HAL_GetTick();
                LED_TOGGLE();
            }
        }
    }
}

/*---------------------------------------------------------------------------
 * TinyUSB callbacks
 *---------------------------------------------------------------------------*/

void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts)
{
    (void)itf;
    (void)rts;

    if (dtr) {
        print_status_banner();
    }
}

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

    ctaphid_rx_packet(buffer, bufsize);
}

void tud_hid_report_complete_cb(uint8_t instance, uint8_t const *report, uint16_t len)
{
    (void)instance;
    (void)report;
    (void)len;

    ctaphid_tx_complete();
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

static void Watchdog_Init(void)
{
    /* IWDG clocked by ~32 kHz LSI: /64 prescaler (500 Hz), reload 4095 -> ~8.2 s */
    IWDG->KR  = 0x5555U; /* Enable register write access */
    IWDG->PR  = 0x04U;   /* Prescaler /64 */
    IWDG->RLR = 4095U;
    IWDG->KR  = 0xAAAAU; /* Reload */
    IWDG->KR  = 0xCCCCU; /* Start watchdog */
}

void OTG_FS_IRQHandler(void)
{
    tud_int_handler(0);
}

void SysTick_Handler(void)
{
    HAL_IncTick();
}

void HardFault_Handler(void)
{
    /* Slow blinks: 1=rng, 2=storage, 3=crypto, 4=loop, 5=early */
    uint32_t count = (init_step == 0U) ? 5U : (uint32_t)init_step;
    while (1) {
        for (uint32_t b = 0; b < count; ++b) {
            LED_ON();
            for (volatile uint32_t i = 0; i < 4500000U; ++i) { __NOP(); }
            LED_OFF();
            for (volatile uint32_t i = 0; i < 4500000U; ++i) { __NOP(); }
        }
        for (volatile uint32_t i = 0; i < 20000000U; ++i) { __NOP(); }
    }
}

static void Error_Handler(void)
{
    __disable_irq();
    while (1) {
        LED_ON();
    }
}
