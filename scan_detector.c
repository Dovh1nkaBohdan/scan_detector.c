

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <signal.h>
#include <inttypes.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <getopt.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_hash.h>
#include <rte_hash_crc.h>
#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_byteorder.h>
#include <rte_malloc.h>

/* ------------------------------------------------------------------ */
/*  Конфігурація                                                       */
/* ------------------------------------------------------------------ */

#define RX_RING_SIZE        1024
#define TX_RING_SIZE        1024
#define NUM_MBUFS            8191
#define MBUF_CACHE_SIZE       250
#define BURST_SIZE             64

#define PKT_RING_SIZE        4096   /* rte_ring між RX і Worker core   */

#define SCAN_HASH_ENTRIES   (1 << 16)   /* макс. кількість унікальних src_ip */
#define SYN_WINDOW_NS       (1ULL * 1000000000ULL)   /* 1 секунда - ковзне вікно */
#define SYN_THRESHOLD        50         /* SYN-пакетів у вікні -> алерт        */
#define ENTRY_TIMEOUT_NS     (5ULL * 1000000000ULL)  /* 5с неактивності -> evict */
#define EVICTION_PERIOD_NS   (1ULL * 1000000000ULL)  /* як часто чистити таблицю */

static volatile bool force_quit = false;

/* Пункт 8: VM-safe mode.
 * Віртуальні NIC (virtio-net у VirtualBox, vmxnet3 у VMware) часто:
 *   - не підтримують ті самі offload'и, що фізичні X710/ConnectX;
 *   - у деяких конфігураціях (особливо NAT-режим у VirtualBox) відмовляють
 *     у promiscuous-режимі - без цього карта в принципі не бачить
 *     "чужого" трафіку сканування, адресованого не на її MAC;
 *   - не мають апаратного IOMMU passthrough, тому замість vfio-pci
 *     використовується uio_pci_generic / igb_uio (див. README.md).
 * Прапорець -V примусово вимикає необов'язкові offload'и та НЕ завершує
 * програму аварійно, якщо promiscuous не вдалося увімкнути. */
static bool vm_safe_mode = false;

/* ------------------------------------------------------------------ */
/*  Стан SYN-сканування на одну src_ip (значення у rte_hash)           */
/* ------------------------------------------------------------------ */

struct syn_state {
    uint64_t window_start_tsc;   /* початок поточного ковзного вікна */
    uint32_t syn_count;          /* лічильник SYN у поточному вікні   */
    uint64_t last_seen_tsc;      /* для eviction застарілих записів   */
};

/* ------------------------------------------------------------------ */
/*  Глобальні ресурси (ініціалізуються в main, з урахуванням NUMA)     */
/* ------------------------------------------------------------------ */

static struct rte_mempool *pktmbuf_pool = NULL;
static struct rte_ring    *pkt_ring     = NULL;
static struct rte_hash    *syn_table    = NULL;
static struct syn_state   *syn_states   = NULL; /* паралельний масив значень */

static uint16_t port_id = 0;

/* ------------------------------------------------------------------ */
/*  Утиліти байт-порядку / логування виявлення                         */
/* ------------------------------------------------------------------ */

static inline void
log_alert(const char *scan_type, uint32_t src_ip_be, uint16_t dst_port_be)
{
    struct in_addr addr;
    addr.s_addr = src_ip_be; /* вже network order, придатний для inet_ntoa */
    printf("[ALERT] %-5s scan: src=%s dst_port=%u\n",
           scan_type, inet_ntoa(addr), rte_be_to_cpu_16(dst_port_be));
}

/* ------------------------------------------------------------------ */
/*  Пункт 4: rte_hash - облік SYN-активності по src_ip                 */
/*  Повертає true, якщо перевищено поріг -> потрібен алерт.            */
/* ------------------------------------------------------------------ */

static bool
track_syn(uint32_t src_ip_be)
{
    int32_t idx;
    uint64_t now = rte_get_tsc_cycles();
    uint64_t now_ns = now * (1000000000ULL / rte_get_tsc_hz());

    idx = rte_hash_lookup(syn_table, &src_ip_be);

    if (idx < 0) {
        /* Нового src_ip ще немає в таблиці - додаємо. */
        int32_t new_idx = rte_hash_add_key(syn_table, &src_ip_be);
        if (new_idx < 0) {
            /* Таблиця переповнена (масштабний спуфінг). Свідомо не блокуємо
             * гарячий шлях - просто пропускаємо облік цього пакета. */
            return false;
        }
        syn_states[new_idx].window_start_tsc = now_ns;
        syn_states[new_idx].syn_count = 1;
        syn_states[new_idx].last_seen_tsc = now_ns;
        return false;
    }

    struct syn_state *st = &syn_states[idx];
    st->last_seen_tsc = now_ns;

    if (now_ns - st->window_start_tsc > SYN_WINDOW_NS) {
        /* Вікно "виїхало" - скидаємо лічильник (ковзне вікно, спрощена версія). */
        st->window_start_tsc = now_ns;
        st->syn_count = 1;
        return false;
    }

    st->syn_count++;
    if (st->syn_count == SYN_THRESHOLD) {
        /* Алерт видаємо один раз на перетині порогу в межах вікна,
         * щоб не заспамити лог. */
        return true;
    }
    return false;
}

/* Неблокуючий garbage collector: викликається periодически з Worker-core,
 * НЕ з окремого потоку, щоб не мати гонок доступу до таблиці. */
static void
evict_stale_entries(void)
{
    uint32_t next = 0;
    const void *key;
    void *data;
    int32_t pos;
    uint64_t now_ns = rte_get_tsc_cycles() * (1000000000ULL / rte_get_tsc_hz());

    /* rte_hash_iterate дозволяє однопрохідний обхід без блокувань запису,
     * поки ми в тому самому lcore, що й усі мутації таблиці. */
    while ((pos = rte_hash_iterate(syn_table, &key, &data, &next)) >= 0) {
        int32_t idx = pos;
        if (now_ns - syn_states[idx].last_seen_tsc > ENTRY_TIMEOUT_NS) {
            rte_hash_del_key(syn_table, key);
            /* Примітка: rte_hash може переставити позиції інших елементів
             * при видаленні (в деяких реалізаціях) - тому ми не покладаємось
             * на idx для інших записів після del_key, а просто продовжуємо
             * ітерацію з наступного "next". */
        }
    }
}

/* ------------------------------------------------------------------ */
/*  Пункт 5 і 6: розбір заголовків з урахуванням змінного IHL          */
/*  та конвертації мережевого порядку байтів у хостовий.               */
/* ------------------------------------------------------------------ */

enum scan_verdict { SCAN_NONE, SCAN_NULL, SCAN_XMAS, SCAN_SYN_ALERT };

static enum scan_verdict
classify_packet(struct rte_mbuf *m)
{
    /* packet_data -> eth_hdr -> ipv4_hdr -> tcp_hdr, з перевіркою довжин. */
    if (unlikely(m->data_len < sizeof(struct rte_ether_hdr)))
        return SCAN_NONE;

    struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
    if (rte_be_to_cpu_16(eth->ether_type) != RTE_ETHER_TYPE_IPV4)
        return SCAN_NONE; /* нас цікавить лише IPv4/TCP */

    if (unlikely(m->data_len < sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr)))
        return SCAN_NONE;

    struct rte_ipv4_hdr *ip =
        (struct rte_ipv4_hdr *)(eth + 1);

    if (ip->next_proto_id != IPPROTO_TCP)
        return SCAN_NONE;

    /* КРИТИЧНО: IHL змінний (опції IPv4). Обчислюємо реальну довжину
     * IP-заголовка замість жорсткого sizeof(struct rte_ipv4_hdr). */
    uint8_t ihl_words = ip->version_ihl & 0x0F;
    uint16_t ip_hdr_len = ihl_words * 4;
    if (unlikely(ip_hdr_len < sizeof(struct rte_ipv4_hdr)))
        return SCAN_NONE; /* пошкоджений/аномальний заголовок */

    size_t offset_to_tcp = sizeof(struct rte_ether_hdr) + ip_hdr_len;
    if (unlikely(m->data_len < offset_to_tcp + sizeof(struct rte_tcp_hdr)))
        return SCAN_NONE;

    struct rte_tcp_hdr *tcp =
        (struct rte_tcp_hdr *)((uint8_t *)eth + offset_to_tcp);

    uint8_t flags = tcp->tcp_flags; /* однобайтове поле - конвертація не потрібна */

    /* NULL scan: жоден прапорець не встановлено. */
    if (flags == 0) {
        log_alert("NULL", ip->src_addr, tcp->src_port);
        return SCAN_NULL;
    }

    /* Xmas scan: FIN + PSH + URG. */
    const uint8_t xmas_mask = RTE_TCP_FIN_FLAG | RTE_TCP_PSH_FLAG | RTE_TCP_URG_FLAG;
    if ((flags & xmas_mask) == xmas_mask) {
        log_alert("XMAS", ip->src_addr, tcp->src_port);
        return SCAN_XMAS;
    }

    /* SYN-flood: облік по ковзному вікну через rte_hash. */
    if (flags & RTE_TCP_SYN_FLAG) {
        if (track_syn(ip->src_addr)) {
            log_alert("SYN", ip->src_addr, tcp->src_port);
            return SCAN_SYN_ALERT;
        }
    }

    return SCAN_NONE;
}

/* ------------------------------------------------------------------ */
/*  Пункт 3: RX-core - лише захоплення трафіку і передача покажчиків   */
/*  через lockless rte_ring. Жодної важкої логіки тут.                 */
/* ------------------------------------------------------------------ */

static int
lcore_rx_main(__rte_unused void *arg)
{
    struct rte_mbuf *bufs[BURST_SIZE];
    unsigned lcore = rte_lcore_id();
    printf("[RX-core %u] старт на NUMA-вузлі %d\n", lcore, rte_socket_id());

    while (!force_quit) {
        const uint16_t nb_rx = rte_eth_rx_burst(port_id, 0, bufs, BURST_SIZE);
        if (nb_rx == 0)
            continue;

        unsigned nb_enq = rte_ring_enqueue_burst(pkt_ring, (void **)bufs, nb_rx, NULL);

        /* Пункт 1: якщо ring переповнений (worker не встигає), пакети,
         * що НЕ влізли в чергу, потрібно звільнити тут-таки, інакше -
         * витік пам'яті пулу hugepages. */
        if (unlikely(nb_enq < nb_rx)) {
            for (uint16_t i = nb_enq; i < nb_rx; i++)
                rte_pktmbuf_free(bufs[i]);
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Worker-core: розбір, класифікація, eviction, і - обов'язково -     */
/*  звільнення mbuf в УСІХ гілках (легітимний / атака / не-TCP).       */
/* ------------------------------------------------------------------ */

static int
lcore_worker_main(__rte_unused void *arg)
{
    struct rte_mbuf *bufs[BURST_SIZE];
    unsigned lcore = rte_lcore_id();
    uint64_t last_eviction_ns = 0;
    printf("[Worker-core %u] старт на NUMA-вузлі %d\n", lcore, rte_socket_id());

    while (!force_quit) {
        unsigned nb_deq = rte_ring_dequeue_burst(pkt_ring, (void **)bufs, BURST_SIZE, NULL);

        for (unsigned i = 0; i < nb_deq; i++) {
            struct rte_mbuf *m = bufs[i];

            /* classify_packet лише читає й логує - незалежно від вердикту,
             * mbuf має бути звільнений рівно один раз. */
            classify_packet(m);
            rte_pktmbuf_free(m);   /* <-- звільнення у ЄДИНІЙ точці виходу,
                                     * щоб виключити витік у будь-якій гілці */
        }

        /* Періодична, неблокуюча очистка застарілих записів таблиці станів.
         * Виконується на цьому ж lcore, тому конкурентного доступу до
         * rte_hash немає і додаткова синхронізація не потрібна. */
        uint64_t now_ns = rte_get_tsc_cycles() * (1000000000ULL / rte_get_tsc_hz());
        if (now_ns - last_eviction_ns > EVICTION_PERIOD_NS) {
            evict_stale_entries();
            last_eviction_ns = now_ns;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Сигнали / завершення                                               */
/* ------------------------------------------------------------------ */

static void
signal_handler(int signum)
{
    if (signum == SIGINT || signum == SIGTERM) {
        printf("\nОтримано сигнал %d, завершення...\n", signum);
        force_quit = true;
    }
}

/* ------------------------------------------------------------------ */
/*  Пункт 2: ініціалізація порту з прив'язкою до NUMA-вузла карти      */
/* ------------------------------------------------------------------ */

static int
port_init(uint16_t pid, struct rte_mempool *mp)
{
    struct rte_eth_conf port_conf = { 0 };
    struct rte_eth_dev_info dev_info;
    struct rte_eth_rxconf rxq_conf;
    struct rte_eth_txconf txq_conf;
    int retval;
    uint16_t nb_rxd = RX_RING_SIZE;
    uint16_t nb_txd = TX_RING_SIZE;

    if (!rte_eth_dev_is_valid_port(pid))
        return -1;

    retval = rte_eth_dev_info_get(pid, &dev_info);
    if (retval != 0) {
        printf("Не вдалося отримати rte_eth_dev_info для порту %u\n", pid);
        return retval;
    }

    /* Пункт 8: physical NIC (i40e/mlx5) зазвичай вміє набагато більше
     * offload'ів, ніж емульовані virtio-net (VirtualBox) чи vmxnet3
     * (VMware). Замість жорсткого набору прапорів прошиваємо в конфіг
     * лише те, що карта РЕАЛЬНО заявляє в dev_info.*_offload_capa - інакше
     * rte_eth_dev_configure() поверне помилку саме на virtio/vmxnet3. */
    port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
    port_conf.txmode.mq_mode = RTE_ETH_MQ_TX_NONE;

    if (dev_info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_CHECKSUM)
        port_conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_CHECKSUM;
    if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS)
        port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MULTI_SEGS;

    if (vm_safe_mode) {
        /* Мінімалістичний конфіг: жодних offload'ів понад ті, що вже
         * ввімкнені вище опційно. Це найнадійніший режим для virtio-net
         * у VirtualBox та vmxnet3 у VMware Workstation/ESXi. */
        printf("VM-safe mode: offload'и обмежено базовими можливостями карти\n");
    }

    retval = rte_eth_dev_configure(pid, 1, 1, &port_conf);
    if (retval != 0) {
        printf("rte_eth_dev_configure() помилка (%d) - перевірте, чи адаптер "
               "у VM налаштовано як virtio-net / vmxnet3 (див. README.md)\n",
               retval);
        return retval;
    }

    retval = rte_eth_dev_adjust_nb_rx_tx_desc(pid, &nb_rxd, &nb_txd);
    if (retval != 0)
        return retval;

    /* КРИТИЧНО: черга приймання створюється саме на socket_id порту,
     * а не lcore, який її обробляє - inакше буде крос-NUMA трафік
     * через UPI/QPI (див. п.2 конспекту). Для virtio-net/vmxnet3 у
     * однопроцесорній VM socket_id зазвичай дорівнює 0, тож ефект
     * NUMA тут номінальний, але код лишається коректним і для
     * multi-vCPU-NUMA конфігурацій (наприклад, VMware vNUMA). */
    int socket_id = rte_eth_dev_socket_id(pid);
    if (socket_id < 0)
        socket_id = 0; /* деякі virtio-net драйвери не репортують NUMA-вузол */

    rxq_conf = dev_info.default_rxconf;
    rxq_conf.offloads = port_conf.rxmode.offloads;
    retval = rte_eth_rx_queue_setup(pid, 0, nb_rxd, socket_id, &rxq_conf, mp);
    if (retval < 0)
        return retval;

    txq_conf = dev_info.default_txconf;
    txq_conf.offloads = port_conf.txmode.offloads;
    retval = rte_eth_tx_queue_setup(pid, 0, nb_txd, socket_id, &txq_conf);
    if (retval < 0)
        return retval;

    retval = rte_eth_dev_start(pid);
    if (retval < 0)
        return retval;

    /* Пункт 8: у VirtualBox (особливо в режимі NAT) та в деяких vSwitch-
     * політиках VMware promiscuous може бути заборонений на рівні
     * гіпервізора (Security policy -> Promiscuous mode: Reject). У такому
     * разі rte_eth_promiscuous_enable() поверне помилку - НЕ валимо
     * програму, а лише попереджаємо, оскільки без promiscuous детектор
     * побачить тільки трафік, явно адресований власному MAC карти. */
    retval = rte_eth_promiscuous_enable(pid);
    if (retval != 0) {
        printf("[УВАГА] Не вдалося увімкнути promiscuous-режим (код %d).\n"
               "        У VirtualBox: Settings -> Network -> Advanced -> "
               "Promiscuous Mode: Allow All.\n"
               "        У VMware: vSwitch Security -> Promiscuous Mode: "
               "Accept.\n", retval);
        if (!vm_safe_mode)
            return retval;
        /* У VM-safe mode свідомо продовжуємо роботу без promiscuous. */
    }

    printf("Порт %u ініціалізовано на NUMA-вузлі %d (driver: %s)\n",
           pid, socket_id, dev_info.driver_name ? dev_info.driver_name : "?");
    return 0;
}

/* ------------------------------------------------------------------ */
/*  Розбір аргументів застосунку (усе, що йде ПІСЛЯ "--" в командному   */
/*  рядку, EAL їх не чіпає). Пункт 8: -V вмикає VM-safe mode.           */
/* ------------------------------------------------------------------ */

static void
parse_app_args(int argc, char **argv)
{
    int opt;
    optind = 1; /* argc/argv тут вже без EAL-частини */

    while ((opt = getopt(argc, argv, "p:V")) != -1) {
        switch (opt) {
        case 'p':
            port_id = (uint16_t)atoi(optarg);
            break;
        case 'V':
            vm_safe_mode = true;
            printf("VM-safe mode увімкнено вручну (-V)\n");
            break;
        default:
            printf("Використання: -- [-p PORT_ID] [-V]\n");
            break;
        }
    }
}

/* ------------------------------------------------------------------ */
/*  main: EAL init, виділення ресурсів з урахуванням NUMA,             */
/*  запуск RX/Worker на окремих lcore.                                 */
/* ------------------------------------------------------------------ */

int
main(int argc, char **argv)
{
    int ret;

    /* ---- EAL ----
     * Приклад запуску (пункт 7):
     *   sudo ./scan_detector -l 0,1,2 -n 4 --socket-mem=1024,1024 -- -p 0
     *
     * Перед запуском:
     *   1) увімкнути IOMMU (Intel VT-d / AMD-Vi) в BIOS,
     *   2) modprobe vfio-pci,
     *   3) dpdk-devbind.py --bind=vfio-pci <PCI-адреса карти>
     *      (без цього vfio-pci заблокує доступ до DMA і жоден порт
     *       не ініціалізується).
     */
    ret = rte_eal_init(argc, argv);
    if (ret < 0)
        rte_exit(EXIT_FAILURE, "Помилка ініціалізації EAL\n");
    argc -= ret;
    argv += ret;

    parse_app_args(argc, argv);

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    if (rte_eth_dev_count_avail() == 0)
        rte_exit(EXIT_FAILURE,
                  "Немає доступних Ethernet-портів. Перевірте:\n"
                  "  - фізична машина: чи виконано dpdk-devbind.py --bind=vfio-pci\n"
                  "  - VirtualBox/VMware: чи адаптер прив'язано до uio_pci_generic/"
                  "igb_uio (див. README.md, розділ VM)\n");

    /* Пункт 8: автовизначення "ми у VM" за назвою драйвера, якщо -V явно
     * не передали. net_virtio і net_vmxnet3 - стандартні PMD-імена для
     * VirtualBox і VMware відповідно. */
    if (!vm_safe_mode) {
        struct rte_eth_dev_info probe_info;
        if (rte_eth_dev_info_get(port_id, &probe_info) == 0 &&
            probe_info.driver_name != NULL &&
            (strstr(probe_info.driver_name, "virtio") != NULL ||
             strstr(probe_info.driver_name, "vmxnet3") != NULL)) {
            vm_safe_mode = true;
            printf("Виявлено віртуальний PMD (%s) - автоматично увімкнено "
                   "VM-safe mode\n", probe_info.driver_name);
        }
    }

    int socket_id = rte_eth_dev_socket_id(port_id);
    if (socket_id < 0)
        socket_id = rte_socket_id();

    /* Пункт 2: mempool виділяємо СУВОРО на NUMA-вузлі мережевої карти. */
    pktmbuf_pool = rte_pktmbuf_pool_create("PKTMBUF_POOL", NUM_MBUFS,
                                            MBUF_CACHE_SIZE, 0,
                                            RTE_MBUF_DEFAULT_BUF_SIZE,
                                            socket_id);
    if (pktmbuf_pool == NULL)
        rte_exit(EXIT_FAILURE, "Не вдалося створити mbuf pool\n");

    if (port_init(port_id, pktmbuf_pool) != 0)
        rte_exit(EXIT_FAILURE, "Не вдалося ініціалізувати порт %u\n", port_id);

    /* Пункт 3: lockless ring, single producer (RX-core) / single consumer
     * (Worker-core) - найшвидший режим без CAS-циклів на кожен елемент. */
    pkt_ring = rte_ring_create("PKT_RING", PKT_RING_SIZE, socket_id,
                                RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (pkt_ring == NULL)
        rte_exit(EXIT_FAILURE, "Не вдалося створити rte_ring\n");

    /* Пункт 4: rte_hash таблиця станів SYN, теж прив'язана до NUMA-вузла. */
    struct rte_hash_parameters hash_params = {
        .name = "SYN_STATE_TABLE",
        .entries = SCAN_HASH_ENTRIES,
        .key_len = sizeof(uint32_t),
        .hash_func = rte_hash_crc,
        .hash_func_init_val = 0,
        .socket_id = socket_id,
    };
    syn_table = rte_hash_create(&hash_params);
    if (syn_table == NULL)
        rte_exit(EXIT_FAILURE, "Не вдалося створити rte_hash\n");

    syn_states = rte_zmalloc_socket("SYN_STATES",
                                     sizeof(struct syn_state) * SCAN_HASH_ENTRIES,
                                     0, socket_id);
    if (syn_states == NULL)
        rte_exit(EXIT_FAILURE, "Не вдалося виділити масив станів SYN\n");

    /* Розподіл ролей по lcore: перший worker-lcore = RX, другий = Worker.
     * У продакшн-варіанті це варто розширити на кілька Worker-ядер
     * (Multiple Consumers) з відповідною зміною RING_F_*_ENQ/DEQ прапорів. */
    unsigned lcore_id;
    int assigned = 0;
    RTE_LCORE_FOREACH_WORKER(lcore_id) {
        if (assigned == 0) {
            rte_eal_remote_launch(lcore_rx_main, NULL, lcore_id);
        } else if (assigned == 1) {
            rte_eal_remote_launch(lcore_worker_main, NULL, lcore_id);
        }
        assigned++;
        if (assigned >= 2)
            break;
    }

    if (assigned < 2)
        rte_exit(EXIT_FAILURE,
                  "Потрібно щонайменше 2 worker-lcore (-l 0,1,2 при запуску)\n");

    rte_eal_mp_wait_lcore();

    /* Коректне звільнення ресурсів. */
    rte_eth_dev_stop(port_id);
    rte_eth_dev_close(port_id);
    rte_hash_free(syn_table);
    rte_free(syn_states);
    rte_ring_free(pkt_ring);
    rte_eal_cleanup();

    return 0;
}
