#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

const char *oui_lookup(const uint8_t mac[6], char *buf, size_t buf_sz);

#ifdef __cplusplus
}
#endif
