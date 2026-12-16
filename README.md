# DPDK Scan Detector

Детектор мережевих сканувань (NULL / Xmas / SYN-flood) на DPDK.
Архітектура: RX-core → lockless `rte_ring` → Worker-core з `rte_hash`
таблицею станів SYN та власною eviction-політикою.

## Вимоги

- DPDK >= 21.11 (встановлений через meson/ninja, з `libdpdk.pc` доступним
  для `pkg-config`)
- Мережева карта з підтримуваним PMD (Intel X710/XL710, Mellanox ConnectX і т.д.)
- Увімкнений IOMMU (Intel VT-d / AMD-Vi) у BIOS
- Hugepages, налаштовані в системі

## Підготовка середовища (обов'язково перед запуском)

```bash
# 1. Hugepages
echo 1024 | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
sudo mkdir -p /mnt/huge
sudo mount -t hugetlbfs nodev /mnt/huge

# 2. IOMMU-драйвер
sudo modprobe vfio-pci

# 3. Відв'язати карту від ядра Linux і прив'язати до vfio-pci
sudo dpdk-devbind.py --status                 # знайти PCI-адресу карти
sudo dpdk-devbind.py --bind=vfio-pci 0000:xx:00.0
```

Якщо IOMMU не увімкнено в BIOS, `vfio-pci` не отримає доступ до DMA і
жоден порт не проініціалізується — це саме той збій, про який ідеться
в пункті 7 технічного конспекту.

## Збірка

```bash
make
```

## Запуск

```bash
sudo ./scan_detector -l 0,1,2 -n 4 --socket-mem=1024,1024 -- -p 0
```

- `-l 0,1,2` — виділити три lcore: керуючий (0) + RX-core (1) + Worker-core (2).
  Обирайте номери ядер, що фізично належать тому самому NUMA-вузлу, до
  якого підключена мережева карта (`lscpu` / `numactl --hardware` /
  `cat /sys/class/net/<iface>/device/numa_node`).
- `--socket-mem=1024,1024` — по 1 ГБ hugepages на кожен NUMA-вузол.

## Запуск у VirtualBox / VMware

Фізичні NIC (X710, ConnectX) недоступні всередині більшості VM, тому
детектор використовує паравіртуальні PMD: **virtio-net** (VirtualBox) або
**vmxnet3** (VMware). Код автоматично визначає це за назвою драйвера
(`net_virtio` / `net_vmxnet3`) і вмикає VM-safe mode — обмежений набір
offload'ів і м'яку обробку відмови promiscuous-режиму. Можна також
форсувати цей режим прапорцем `-V`.

### Ключова відмінність від фізичного заліза: немає vfio-pci з IOMMU

Nested IOMMU passthrough в гостьовій VM здебільшого недоступний (потребує
nested virtualization / vIOMMU, що вимкнено за замовчуванням і в
VirtualBox, і у VMware Workstation). Тому замість `vfio-pci` карту
прив'язують до `uio_pci_generic` (або `igb_uio` зі складеного окремо
`dpdk-kmods`):

```bash
sudo modprobe uio
sudo modprobe uio_pci_generic
sudo dpdk-devbind.py --status
sudo dpdk-devbind.py --bind=uio_pci_generic 0000:xx:00.0
```

`uio_pci_generic` не підтримує MSI-X, але для DPDK-застосунку, що працює
в poll-mode (як цей детектор), це не має значення — переривання все одно
не використовуються.

### VirtualBox

1. Тип адаптера мережевої карти: **Settings → Network → Advanced →
   Adapter Type: Paravirtualized Network (virtio-net)**.
2. Режим мережі: **Bridged Adapter** (NAT не пропускає "чужий" трафік,
   якого і стосується детектування сканів) або **Internal Network**, якщо
   тестуєте атаку з іншої VM.
3. **Advanced → Promiscuous Mode: Allow All** — без цього гостьова ОС
   бачитиме лише пакети, явно адресовані її MAC-адресі, і NULL/Xmas/SYN-
   скани на чужі IP просто не долетять до карти.
4. Усередині гостьової ОС hugepages і `uio_pci_generic` налаштовуються так
   само, як описано вище.

### VMware (Workstation / ESXi)

1. Тип адаптера: **vmxnet3** (не e1000/e1000e — DPDK-підтримка vmxnet3
   значно повніша).
2. На рівні vSwitch / Port Group: **Security policy**:
   - Promiscuous Mode: **Accept**
   - MAC Address Changes: **Accept**
   - Forged Transmits: **Accept**

   (В ESXi це задається у властивостях vSwitch/Port Group; у Workstation —
   через `vmnetcfg` або редагування `.vmx`.)
3. Для ESXi додатково варто виділити VM `reservation` на CPU (без нього
   планувальник хоста може "красти" такти в poll-mode ядер і спотворювати
   вимірювання SYN-вікна).

### Збірка та запуск у VM

```bash
make ARCH=generic          # без -march=native, безпечно для VM
sudo ./scan_detector -l 0,1,2 -n 2 --socket-mem=512 -- -p 0 -V
```

`-n 2` — VM зазвичай має один пам'ятевий канал; завищене значення просто
ігнорується EAL, але для чистоти краще вказати реалістичне число.
`--socket-mem=512` — memory footprint у VM зазвичай суттєво менший, ніж на
залізі; підганяйте під виділену VM пам'ять.

## Обмеження поточної версії / куди рухатись далі

- Один Worker-core (Single Consumer). Для масштабування на кілька Worker-ядер
  потрібно перейти на `RING_F_MC_DEQ` (Multiple Consumers) і розподіляти
  пакети між воркерами через RSS на самій карті або через хешування по src_ip.
- Поріг `SYN_THRESHOLD` і вікно `SYN_WINDOW_NS` — фіксовані константи;
  у продакшні варто виносити їх у конфіг і адаптувати під профіль трафіку.
- Алерти зараз лише пишуться в stdout — для реальної експлуатації варто
  віддавати їх у чергу подій (наприклад, ще один `rte_ring` до контрольного
  потоку) замість `printf` на гарячому шляху.
