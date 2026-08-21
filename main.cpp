#include <pcap/pcap.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_APS 256
#define ESSID_MAX_LEN 32
#define RADIOTAP_DLT 127

typedef struct {
    uint8_t bssid[6];
    char essid[ESSID_MAX_LEN + 1];
    char enc[8];
    int8_t power;
    uint8_t channel;
    uint64_t beacons;
    uint64_t data;
    time_t last_seen;
} ap_info;

static ap_info aps[MAX_APS];
static size_t ap_count;
static bool running = true;

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int align_offset(int offset, int alignment) {
    return (offset + alignment - 1) & ~(alignment - 1);
}

static int frequency_to_channel(uint16_t frequency) {
    if (frequency == 2484)
        return 14;
    if (frequency >= 2412 && frequency <= 2472)
        return (frequency - 2407) / 5;
    if (frequency >= 5000 && frequency <= 5895)
        return (frequency - 5000) / 5;
    if (frequency >= 5955 && frequency <= 7115)
        return (frequency - 5950) / 5;
    return 0;
}

/* Extract only the Radiotap fields needed by this program: channel and signal. */
static void parse_radiotap(const uint8_t *packet, int length,
                           int8_t *power, uint8_t *channel) {
    static const uint8_t alignments[] = {8, 1, 1, 2, 2, 1};
    static const uint8_t sizes[] = {8, 1, 1, 4, 2, 1};
    uint32_t present[8];
    int word_count = 0;
    int offset = 4;
    int field_offset;
    int field;

    *power = -127;
    *channel = 0;

    do {
        if (word_count == 8 || offset + 4 > length)
            return;
        present[word_count] = read_le32(packet + offset);
        offset += 4;
    } while (present[word_count++] & 0x80000000);

    field_offset = offset;
    for (field = 0; field <= 5; ++field) {
        if (!(present[0] & (1 << field)))
            continue;

        field_offset = align_offset(field_offset, alignments[field]);
        if (field_offset + sizes[field] > length)
            return;

        if (field == 3) {
            int ch = frequency_to_channel(read_le16(packet + field_offset));
            if (ch > 0)
                *channel = (uint8_t)ch;
        } else if (field == 5) {
            *power = (int8_t)packet[field_offset];
        }
        field_offset += sizes[field];
    }
}

static ap_info *find_ap(const uint8_t *bssid) {
    size_t i;
    for (i = 0; i < ap_count; ++i) {
        if (memcmp(aps[i].bssid, bssid, 6) == 0)
            return &aps[i];
    }
    return NULL;
}

static ap_info *find_or_add_ap(const uint8_t *bssid) {
    ap_info *ap = find_ap(bssid);
    if (ap != NULL)
        return ap;
    if (ap_count == MAX_APS)
        return NULL;

    ap = &aps[ap_count++];
    memset(ap, 0, sizeof(*ap));
    memcpy(ap->bssid, bssid, 6);
    strcpy(ap->essid, "<hidden>");
    strcpy(ap->enc, "OPN");
    ap->power = -127;
    return ap;
}

static int is_wpa_information_element(const uint8_t *data, int length) {
    return length >= 4 && data[0] == 0x00 && data[1] == 0x50 &&
           data[2] == 0xf2 && data[3] == 0x01;
}

static void process_beacon(const uint8_t *frame, int length,
                           int8_t power, uint8_t radiotap_channel) {
    const uint8_t *bssid;
    const uint8_t *tags;
    int tags_length;
    int offset = 0;
    uint16_t capability;
    ap_info *ap;
    int has_rsn = 0;
    int has_wpa = 0;

    if (length < 36)
        return;

    bssid = frame + 16;
    capability = read_le16(frame + 34);
    tags = frame + 36;
    tags_length = length - 36;

    ap = find_or_add_ap(bssid);
    if (ap == NULL)
        return;

    ap->beacons++;
    ap->power = power;
    ap->last_seen = time(NULL);
    if (radiotap_channel != 0)
        ap->channel = radiotap_channel;

    while (offset + 2 <= tags_length) {
        uint8_t id = tags[offset];
        uint8_t tag_length = tags[offset + 1];
        const uint8_t *data = tags + offset + 2;

        if (offset + 2 + tag_length > tags_length)
            break;

        if (id == 0) {
            int copy_length = tag_length > ESSID_MAX_LEN
                                  ? ESSID_MAX_LEN
                                  : tag_length;
            if (copy_length == 0) {
                strcpy(ap->essid, "<hidden>");
            } else {
                memcpy(ap->essid, data, copy_length);
                ap->essid[copy_length] = '\0';
            }
        } else if (id == 3 && tag_length >= 1) {
            ap->channel = data[0];
        } else if (id == 48) {
            has_rsn = 1;
        } else if (id == 221 && is_wpa_information_element(data, tag_length)) {
            has_wpa = 1;
        }

        offset += 2 + tag_length;
    }

    if (has_rsn)
        strcpy(ap->enc, "WPA2");
    else if (has_wpa)
        strcpy(ap->enc, "WPA");
    else if (capability & 0x0010)
        strcpy(ap->enc, "WEP");
    else
        strcpy(ap->enc, "OPN");
}

static void process_data(const uint8_t *frame, int length) {
    const uint8_t *bssid;
    uint16_t frame_control;
    int to_ds;
    int from_ds;
    ap_info *ap;

    if (length < 24)
        return;

    frame_control = read_le16(frame);
    to_ds = (frame_control >> 8) & 1;
    from_ds = (frame_control >> 9) & 1;

    if (to_ds && from_ds)
        return;
    if (to_ds)
        bssid = frame + 4;
    else if (from_ds)
        bssid = frame + 10;
    else
        bssid = frame + 16;

    ap = find_ap(bssid);
    if (ap != NULL) {
        ap->data++;
        ap->last_seen = time(NULL);
    }
}

static void process_packet(const uint8_t *packet, int length) {
    int radiotap_length;
    const uint8_t *frame;
    int frame_length;
    uint16_t frame_control;
    unsigned int type;
    unsigned int subtype;
    int8_t power;
    uint8_t channel;

    if (length < 8 || packet[0] != 0)
        return;

    radiotap_length = read_le16(packet + 2);
    if (radiotap_length < 8 || radiotap_length > length)
        return;

    parse_radiotap(packet, radiotap_length, &power, &channel);
    frame = packet + radiotap_length;
    frame_length = length - radiotap_length;
    if (frame_length < 2)
        return;

    frame_control = read_le16(frame);
    type = (frame_control >> 2) & 0x3;
    subtype = (frame_control >> 4) & 0xf;

    if (type == 0 && subtype == 8)
        process_beacon(frame, frame_length, power, channel);
    else if (type == 2)
        process_data(frame, frame_length);
}

static void print_table(const char *interface_name, time_t started) {
    size_t i;
    time_t now = time(NULL);

    printf("\033[2J\033[H");
    printf("airodump  interface: %s  elapsed: %lds  APs: %zu\n\n",
           interface_name, (long)(now - started), ap_count);
    printf(" BSSID              PWR  Beacons    #Data  CH  ENC   ESSID\n");
    printf(" -----------------------------------------------------------------------\n");

    for (i = 0; i < ap_count; ++i) {
        const ap_info *ap = &aps[i];
        printf(" %02X:%02X:%02X:%02X:%02X:%02X  %4d  %7llu  %7llu  %2u  %-4s  %s\n",
               ap->bssid[0], ap->bssid[1], ap->bssid[2],
               ap->bssid[3], ap->bssid[4], ap->bssid[5],
               ap->power, (unsigned long long)ap->beacons,
               (unsigned long long)ap->data, ap->channel,
               ap->enc, ap->essid);
    }
    fflush(stdout);
}

static void handle_signal(int signal_number) {
    (void)signal_number;
    running = false;
}

int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct pcap_pkthdr *header;
    const unsigned char *packet;
    time_t started;
    time_t last_print = 0;
    int result;

    if (argc != 2) {
        fprintf(stderr, "syntax : %s <interface>\n", argv[0]);
        fprintf(stderr, "sample : %s mon0\n", argv[0]);
        return -1;
    }

    handle = pcap_open_live(argv[1], 65535, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "pcap_open_live(%s) failed: %s\n", argv[1], errbuf);
        return -1;
    }

    if (pcap_datalink(handle) != RADIOTAP_DLT) {
        fprintf(stderr,
                "%s does not provide Radiotap headers (datalink=%d). "
                "Use a monitor-mode interface.\n",
                argv[1], pcap_datalink(handle));
        pcap_close(handle);
        return -1;
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    started = time(NULL);

    while (running) {
        result = pcap_next_ex(handle, &header, &packet);
        if (result == 1)
            process_packet(packet, header->caplen);
        else if (result == -1) {
            fprintf(stderr, "pcap_next_ex failed: %s\n", pcap_geterr(handle));
            pcap_close(handle);
            return -1;
        } else if (result == -2) {
            break;
        }

        if (time(NULL) != last_print) {
            last_print = time(NULL);
            print_table(argv[1], started);
        }
    }

    printf("\nCapture stopped.\n");
    pcap_close(handle);
    return 0;
}

