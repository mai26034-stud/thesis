#include "handshake.h"
#include "credential.h"
#include "transport.h"
#include "kem.h"
#include "kem_internal.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include "metrics.h"
#include "channel.h"
#define WARMUP 3
#define ITERATIONS 30
#define SERVER_NAME "test-server"
#define CLIENT_NAME "test-client"

enum{ REJECT_NONE, REJECT_CA, REJECT_CLIENT_NAME, REJECT_SERVER_NAME};

static int pong_client(int fd, record_dir_t *rx){
    uint8_t buf[64];
    size_t n;
    uint8_t ct;
    if(channel_recv(fd, rx, buf, sizeof(buf), &n, &ct) != KEM_SUCCESS) return 1;
    if(ct != REC_TYPE_APPDATA || n != 4 || memcmp(buf, "pong", 4) != 0) return 1;
    return 0;
}

static int ping_server(int fd, record_dir_t *tx, record_dir_t *rx){
    const uint8_t pong[4] = {'p','o','n','g'};
    uint8_t buf[64];
    size_t n;
    uint8_t ct;
    if(channel_recv(fd, rx, buf, sizeof(buf), &n, &ct) != KEM_SUCCESS) return 1;
    if(ct != REC_TYPE_APPDATA || n != 4 || memcmp(buf, "ping", 4) != 0) return 1;
    if(channel_send(fd, tx, REC_TYPE_APPDATA, pong, 4, NULL) != KEM_SUCCESS) return 1;
    return 0;
}

static int one_handshake(const char *auth_kem_name, const char *label, uint16_t port, const uint8_t *ca_pub, const uint8_t *cred, size_t cred_len, const uint8_t *srv_sk, const identity_t *client_id, const uint8_t *client_ca_pub, int iteration){
    fflush(stdout);
    pid_t pid = fork();
    if(pid < 0) return 1;
    if(pid == 0){
        int fd = transport_server_accept(port);
        if(fd < 0) exit(1);
        record_dir_t app_tx, app_rx;
        wire_stats_t stats;
        wire_stats_init(&stats);
        timings_t tm;
        timings_init(&tm);
        kem_status_t r = handshake_server(fd, auth_kem_name, cred, cred_len, srv_sk, client_ca_pub, CLIENT_NAME, &app_tx, &app_rx, &stats, &tm);
        if(r != KEM_SUCCESS){
            fprintf(stderr, "[%s] Server handshake failed.\n", label);
            transport_close(fd);
            exit(1);
        }
        if(iteration > 0) metrics_csv_row(stdout, label, "server", iteration, &tm, &stats);
        if(ping_server(fd, &app_tx, &app_rx) != 0){
            fprintf(stderr, "[%s] Server ping/pong failed.\n", label);
            transport_close(fd);
            record_clear(&app_tx);
            record_clear(&app_rx);
            exit(1);
        }
        transport_close(fd);
        fflush(stdout);
        record_clear(&app_tx);
        record_clear(&app_rx);
        exit(0);
    }

    int fd = -1;
    for(int attempt = 0; attempt < 50 && fd < 0; attempt++){
        fd = transport_client_connect("127.0.0.1", port);
        if(fd < 0) usleep(10000);
    }
    if(fd < 0){
        waitpid(pid, NULL, 0);
        return 1;
    }
    record_dir_t app_tx, app_rx;
    wire_stats_t stats;
    wire_stats_init(&stats);
    int ok = 0;
    timings_t tm;
    timings_init(&tm);
    const uint8_t ping[4] = {'p','i','n','g'};
    if(handshake_client(fd, auth_kem_name, ca_pub, SERVER_NAME, client_id, ping, 4, &app_tx, &app_rx, &stats, &tm) != KEM_SUCCESS){
        fprintf(stderr, "[%s] Client handshake failed.\n", label);
        ok = 1;
    } else{
        if(iteration > 0) metrics_csv_row(stdout, label, "client", iteration, &tm, &stats);
        if(pong_client(fd, &app_rx) != 0){
            fprintf(stderr, "[%s] Client ping/pong failed.\n", label);
            ok = 1;
        }
    }
    transport_close(fd);
    record_clear(&app_tx);
    record_clear(&app_rx);
    int status;
    waitpid(pid, &status, 0);
    if(!WIFEXITED(status) || WEXITSTATUS(status) != 0){
        fprintf(stderr, "[%s] Server process failed.\n", label);
        ok = 1;
    }
    return ok;
}

static int run_handshake(const char *auth_kem_name, uint16_t port, int mutual, int reject){
    uint8_t ca_pub[CA_PUB_LEN], ca_priv[CA_PRIV_LEN];
    uint8_t other_pub[CA_PUB_LEN], other_priv[CA_PRIV_LEN];
    uint8_t cred[16384], cli_cred[16384];
    size_t cred_len = 0, cli_cred_len = 0;
    const char *srv_name = (reject == REJECT_SERVER_NAME) ? CLIENT_NAME : SERVER_NAME;
    const char *cli_name = (reject == REJECT_CLIENT_NAME) ? "other-device" : CLIENT_NAME;
    int wrong_ca = (reject == REJECT_CA);
    char label[64];
    int failures = 0;
    if(ca_keygen(ca_pub, ca_priv) != KEM_SUCCESS || ca_keygen(other_pub, other_priv) != KEM_SUCCESS) return 1;
    kem_t *auth = kem_open(auth_kem_name);
    if(auth == NULL) return 1;
    uint8_t *srv_pk = malloc(kem_pk_len(auth));
    uint8_t *srv_sk = malloc(kem_sk_len(auth));
    uint8_t *cli_pk = malloc(kem_pk_len(auth));
    uint8_t *cli_sk = malloc(kem_sk_len(auth));
    kem_status_t r = (srv_pk && srv_sk && cli_pk && cli_sk) ? KEM_SUCCESS : KEM_ERROR;
    if(r == KEM_SUCCESS) r = kem_keypair(auth, srv_pk, srv_sk);
    if(r == KEM_SUCCESS) r = credential_create((const uint8_t *)srv_name, strlen(srv_name), srv_pk, kem_pk_len(auth), ca_priv, ca_pub, cred, sizeof(cred), &cred_len);
    if(r == KEM_SUCCESS && mutual) r = kem_keypair(auth, cli_pk, cli_sk);
    if(r == KEM_SUCCESS && mutual) r = credential_create((const uint8_t *)cli_name, strlen(cli_name), cli_pk, kem_pk_len(auth), wrong_ca ? other_priv : ca_priv, wrong_ca ? other_pub : ca_pub, cli_cred, sizeof(cli_cred), &cli_cred_len);
    identity_t cli = {cli_cred, cli_cred_len, cli_sk};
    snprintf(label, sizeof(label), "%s%s", auth_kem_name, mutual ? "-mutual" : "");
    if(r != KEM_SUCCESS){
        failures = 1;
    }else if(reject != REJECT_NONE){
        if(one_handshake(auth_kem_name, label, port, ca_pub, cred, cred_len, srv_sk, &cli, ca_pub, -1) == 0){
            fprintf(stderr, "[%s] bad credential accepted (case %d)\n", label, reject);
            failures = 1;
        }else{
            fprintf(stderr, "[%s] bad credential rejected (case %d): OK\n", label, reject);
        }
    }else{
        for(int i = 0; i <WARMUP + ITERATIONS; i++){
            int iter = (i < WARMUP)? -1 : (i - WARMUP + 1);
            if(one_handshake(auth_kem_name, label, port + i, ca_pub, cred, cred_len, srv_sk, mutual ? &cli : NULL, mutual ? ca_pub : NULL, iter) != 0) failures++;
        }
    }
    kem_close(auth);
    free(srv_pk);
    free(srv_sk);
    free(cli_pk);
    free(cli_sk);
    return failures;
}

int main(void){
    int failures = 0;
    metrics_csv_header(stdout);
    fflush(stdout);
    failures += run_handshake("ML-KEM-768", 19000, 0, 0);
    failures += run_handshake("HQC-3", 19100, 0, 0);
    failures += run_handshake("X-Wing", 19200, 0, 0);
    failures += run_handshake("ML-KEM-768", 19300, 1, 0);
    failures += run_handshake("HQC-3", 19400, 1, 0);
    failures += run_handshake("X-Wing", 19500, 1, 0);
    failures += run_handshake("ML-KEM-768", 19600, 1, REJECT_CA);
    failures += run_handshake("ML-KEM-768", 19610, 1, REJECT_CLIENT_NAME);
    failures += run_handshake("ML-KEM-768", 19620, 1, REJECT_SERVER_NAME);
    return failures;
}
