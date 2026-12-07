#include "usb_io.h"

#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_err.h"

static bool s_usb_driver_ready = false;

void usb_io_init(
	void
) {
	usb_serial_jtag_driver_config_t usb_cfg = {
		.tx_buffer_size = 2048,
		.rx_buffer_size = 512,
	};
	if (usb_serial_jtag_driver_install(&usb_cfg) == ESP_OK) {
		usb_serial_jtag_vfs_use_driver();
		s_usb_driver_ready = true;
	}

#if !CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
	int32_t flags = (int32_t)fcntl(STDIN_FILENO, F_GETFL, 0);
	if (flags >= 0)
		fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK);
#endif
}

int16_t usb_io_read_byte(
	void
) {
	if (s_usb_driver_ready) {
		uint8_t ch = 0;
		int8_t n = (int8_t)usb_serial_jtag_read_bytes(&ch, 1, pdMS_TO_TICKS(20));
		if (n > 0)
			return (int16_t)ch;
	}

#if !CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
	int16_t c = (int16_t)fgetc(stdin);
	if (c != (int16_t)EOF)
		return c;
#endif

	if (!s_usb_driver_ready)
		vTaskDelay(pdMS_TO_TICKS(20));
	return -1;
}

bool usb_io_read_line(
	char *buf,
	uint16_t buf_size
) {
	if (buf == NULL || buf_size == 0)
		return false;

	uint16_t len = 0;
	for (;;) {
		int16_t ch = usb_io_read_byte();
		if (ch < 0)
			continue;
		if (ch == '\r' || ch == '\n') {
			if (len > 0) {
				buf[len] = '\0';
				return true;
			}
		} else if (len + 1 < buf_size)
			buf[len++] = (char)ch;
	}
}
