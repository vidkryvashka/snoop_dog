#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void usb_io_init(void);

int16_t usb_io_read_byte(void);

bool usb_io_read_line(
	char *buf,
	uint16_t buf_size
);

#ifdef __cplusplus
}
#endif
