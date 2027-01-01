#include "trace.h"
#include "wire.h"
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static const char *role = "";

static void pause_line(void){
    const char *ms = getenv("DEMO_DELAY");
    if(ms != NULL && atoi(ms) > 0) usleep((useconds_t)atoi(ms) * 1000);
}

static const char *msg_name(uint8_t type){
    switch(type){
        case WIRE_CLIENT_HELLO: return "ClientHello";
        case WIRE_SERVER_HELLO: return "ServerHello";
        case WIRE_ENCRYPTED_EXTENSIONS: return "{EncryptedExtensions}";
        case WIRE_CERT_REQUEST: return "{CertificateRequest}";
        case WIRE_SERVER_AUTH:
        case WIRE_CLIENT_CRED: return "{Certificate}";
        case WIRE_CLIENT_AUTH:
        case WIRE_SERVER_KEMENC: return "{KEMEncapsulation}";
        case WIRE_FINISHED: return "{Finished}";
        default: return "?";
    }
}

static const char *mqtt_name(const uint8_t *data, size_t len){
    if(len == 0) return "[Application Data]";
    switch(data[0] >> 4){
        case 1: return "[MQTT CONNECT]";
        case 2: return "[MQTT CONNACK]";
        case 3: return "[MQTT PUBLISH]";
        case 4: return "[MQTT PUBACK]";
        case 14: return "[MQTT DISCONNECT]";
        default: return "[Application Data]";
    }
}

static void print_msg(int sent, const char *name, size_t bytes){
    fprintf(stderr, "%-9s %s %-22s %6zu B\n", role, sent ? "-->" : "<--", name, bytes);
    pause_line();
}

void trace_role(const char *name){
    role = name;
}

void trace_msg(int sent, uint8_t type, size_t bytes){
    print_msg(sent, msg_name(type), bytes);
}

void trace_app(int sent, const uint8_t *data, size_t len, size_t bytes){
    print_msg(sent, mqtt_name(data, len), bytes);
}

void trace_note(const char *fmt, ...){
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "%-9s     ", role);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    pause_line();
}

void trace_key(const char *label, const uint8_t *secret){
    uint8_t d[32];
    if(wc_Sha256Hash(secret, 32, d) != 0) return;
    trace_note("key %-5s  fingerprint %02x%02x%02x%02x", label, d[0], d[1], d[2], d[3]);
}