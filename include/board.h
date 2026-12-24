#ifndef KEYLET_BOARD_H
#define KEYLET_BOARD_H

#include "stm32f4xx_hal.h"

/* Onboard status LED (PC13, active-low on Black Pill V2.0) */
#define LED_GPIO_PORT       GPIOC
#define LED_GPIO_PIN        GPIO_PIN_13
#define LED_ON()            HAL_GPIO_WritePin(LED_GPIO_PORT, LED_GPIO_PIN, GPIO_PIN_RESET)
#define LED_OFF()           HAL_GPIO_WritePin(LED_GPIO_PORT, LED_GPIO_PIN, GPIO_PIN_SET)
#define LED_TOGGLE()        HAL_GPIO_TogglePin(LED_GPIO_PORT, LED_GPIO_PIN)

/* Onboard KEY button (PA0, active-low with internal pull-up) */
#define BTN_GPIO_PORT       GPIOA
#define BTN_GPIO_PIN        GPIO_PIN_0
#define BTN_PRESSED()       (HAL_GPIO_ReadPin(BTN_GPIO_PORT, BTN_GPIO_PIN) == GPIO_PIN_RESET)

/* USB OTG FS pins (AF10) */
#define USB_DM_PIN          GPIO_PIN_11
#define USB_DP_PIN          GPIO_PIN_12
#define USB_GPIO_PORT       GPIOA

#endif /* KEYLET_BOARD_H */
