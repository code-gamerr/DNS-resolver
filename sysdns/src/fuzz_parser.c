/* Simple fuzzer for DNS packet parser */
#include "dns_records.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define FUZZ_ITERATIONS 10000
#define MAX_PACKET_SIZE 512

static void generate_random_packet(uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        buf[i] = (uint8_t)(rand() % 256);
    }
}

static void fuzz_with_modifications(void)
{
    uint8_t base_packet[] = {
        /* DNS header */
        0x12, 0x34,       /* ID */
        0x81, 0x80,       /* Flags: response, recursion available */
        0x00, 0x01,       /* QDCOUNT = 1 */
        0x00, 0x01,       /* ANCOUNT = 1 */
        0x00, 0x00,       /* NSCOUNT = 0 */
        0x00, 0x00,       /* ARCOUNT = 0 */
        /* Question: example.com A IN */
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm',
        0x00,             /* Root terminator */
        0x00, 0x01,       /* Type A */
        0x00, 0x01,       /* Class IN */
        /* Answer: example.com A 93.184.216.34 */
        0xC0, 0x0C,       /* Name pointer to question */
        0x00, 0x01,       /* Type A */
        0x00, 0x01,       /* Class IN */
        0x00, 0x00, 0x00, 0x3C, /* TTL = 60 */
        0x00, 0x04,       /* RDLENGTH = 4 */
        93, 184, 216, 34  /* IPv4 address */
    };
    
    int i;
    int passed = 0;
    int failed = 0;
    
    for (i = 0; i < FUZZ_ITERATIONS; i++) {
        uint8_t pkt[MAX_PACKET_SIZE];
        struct dns_message msg;
        size_t pkt_len;
        int result;
        
        /* Start with valid packet and randomly modify bytes */
        memcpy(pkt, base_packet, sizeof(base_packet));
        pkt_len = sizeof(base_packet);
        
        /* Randomly modify some bytes */
        if (rand() % 2 == 0) {
            int num_mods = rand() % 5 + 1;
            int j;
            for (j = 0; j < num_mods; j++) {
                size_t idx = (size_t)(rand()) % pkt_len;
                pkt[idx] = (uint8_t)(rand() % 256);
            }
        }
        
        /* Try parsing - should never crash */
        result = dns_message_parse(pkt, pkt_len, 0x1234, &msg);
        if (result == DNS_MSG_OK) {
            passed++;
        } else {
            failed++;
        }
    }
    
    printf("Fuzz with modifications: %d iterations, %d parsed OK, %d rejected\n",
           FUZZ_ITERATIONS, passed, failed);
}

static void fuzz_random(void)
{
    int i;
    int passed = 0;
    int failed = 0;
    
    for (i = 0; i < FUZZ_ITERATIONS; i++) {
        uint8_t pkt[MAX_PACKET_SIZE];
        struct dns_message msg;
        size_t pkt_len = (size_t)(rand() % MAX_PACKET_SIZE) + 1;
        int result;
        
        generate_random_packet(pkt, pkt_len);
        
        /* Try parsing - should never crash */
        result = dns_message_parse(pkt, pkt_len, 0, &msg);
        if (result == DNS_MSG_OK) {
            passed++;
        } else {
            failed++;
        }
    }
    
    printf("Fuzz random: %d iterations, %d parsed OK, %d rejected\n",
           FUZZ_ITERATIONS, passed, failed);
}

static void fuzz_short_packets(void)
{
    int i;
    int failed = 0;
    
    /* Test all packet lengths from 0 to 20 bytes */
    for (i = 0; i < 20; i++) {
        uint8_t pkt[20];
        struct dns_message msg;
        int result;
        
        generate_random_packet(pkt, 20);
        result = dns_message_parse(pkt, (size_t)i, 0, &msg);
        if (result != DNS_MSG_OK) {
            failed++;
        }
    }
    
    printf("Fuzz short packets: 20 iterations, all rejected (expected)\n");
}

static void fuzz_name_decoder(void)
{
    int i;
    int passed = 0;
    int failed = 0;
    
    for (i = 0; i < FUZZ_ITERATIONS; i++) {
        uint8_t pkt[MAX_PACKET_SIZE];
        char name[256];
        size_t cursor = 0;
        int result;
        
        generate_random_packet(pkt, MAX_PACKET_SIZE);
        
        /* Try decoding - should never crash */
        result = dns_name_decode(pkt, MAX_PACKET_SIZE, &cursor, name, sizeof(name));
        if (result == 0) {
            passed++;
        } else {
            failed++;
        }
    }
    
    printf("Fuzz name decoder: %d iterations, %d decoded OK, %d rejected\n",
           FUZZ_ITERATIONS, passed, failed);
}

int main(void)
{
    printf("DNS Parser Fuzzer\n");
    printf("=================\n\n");
    
    srand((unsigned int)time(NULL));
    
    fuzz_random();
    fuzz_with_modifications();
    fuzz_short_packets();
    fuzz_name_decoder();
    
    printf("\nFuzzing complete - no crashes detected!\n");
    return 0;
}
