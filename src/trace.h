#ifndef TRACE_H
#define TRACE_H

#ifdef DEMO_TRACE
#include <stdint.h>
#include <stddef.h>

void trace_role(const char *name);
void trace_msg(int sent, uint8_t type, size_t bytes);
void trace_app(int sent, const uint8_t *data, size_t len, size_t bytes);
void trace_note(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void trace_key(const char *label, const uint8_t *secret);

#define TRACE_ROLE(name) trace_role(name)
#define TRACE_MSG(sent, type, bytes) trace_msg(sent, type, bytes)
#define TRACE_APP(sent, data, len, bytes) trace_app(sent, data, len, bytes)
#define TRACE_NOTE(...) trace_note(__VA_ARGS__)
#define TRACE_KEY(label, secret) trace_key(label, secret)
#else
#define TRACE_ROLE(name) ((void)0)
#define TRACE_MSG(sent, type, bytes) ((void)0)
#define TRACE_APP(sent, data, len, bytes) ((void)0)
#define TRACE_NOTE(...) ((void)0)
#define TRACE_KEY(label, secret) ((void)0)
#endif

#endif