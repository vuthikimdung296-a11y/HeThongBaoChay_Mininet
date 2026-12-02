# README tổng hợp – Hệ thống cảnh báo cháy thông minh trên Mininet

Tài liệu này tổng hợp kiến trúc, cấu hình, luồng xử lý, vai trò từng tệp mã nguồn,
cách chạy và kết quả đầu ra của repo `HeThongBaoChay_Mininet`. Các giá trị cấu hình
được ghi theo mã nguồn hiện tại; nếu tài liệu cũ hoặc ảnh sơ đồ khác với mã, hãy
đối chiếu lại phần **Cấu hình thực tế và các điểm cần lưu ý** bên dưới.

## 1. Mục tiêu và kiến trúc tổng thể

Mạng Mininet mô phỏng hệ thống cảnh báo cháy nhiều tầng: các host cảm biến gửi
MQTT, các host camera gửi UDP/iperf3, Gateway định tuyến giữa các VLAN, và host
`atk` tạo tải SYN/UDP trong mạng lab. QoS phân loại và xếp hàng traffic; Edge AI
phân tích metadata header, phân loại trạng thái và có thể áp dụng firewall
nftables. Dashboard Streamlit hiển thị live metrics, dữ liệu kiểm thử và điều
khiển các kịch bản qua daemon chạy trong tiến trình Mininet.

```text
hs01..hs10 (300 cảm biến logic) ─┐
cam01..cam20 (UDP/iperf3) ───────┼── OVS s1 ── gw ── srv (Mosquitto/iperf3)
atk (mạng ngoài mô phỏng) ────────────────┘
                                  ├── QoS: nft marks → HTB/FQ-CoDel
                                  ├── Edge AI: metadata 1 giây → Random Forest
                                  ├── Firewall: bảng riêng nftables inet ddos
                                  └── JSON live → Web Dashboard
```

### Cấu hình mạng được tạo bởi mã nguồn

| Thành phần | Số lượng / cấu hình |
|---|---|
| Tầng logic | 10 |
| Cảm biến logic | 300; 10 host Mininet `hs01`–`hs10`, mỗi host có 30 IP |
| Camera | 20 host `cam01`–`cam20`, 2 camera logic mỗi tầng |
| Gateway / server / host tấn công | `gw`, `srv`, `atk` |
| Switch | OVS `s1`, chạy standalone, không cần SDN controller |
| Tổng node | 34 node Mininet (10 host cảm biến + 20 camera + gw + srv + atk + s1) |
| Link mặc định | `Network/config.py`: 40 Mbps, trễ 1 ms cho mỗi liên kết |

Mỗi host `hs` có một IP chính và 29 IP phụ trên cùng interface; đây là cách gom
300 thiết bị logic vào 10 host, không phải 300 namespace riêng. IP cảm biến được
sinh bởi `Network/ip_plan.py`: tầng 1 dùng `10.0.10.33`–`10.0.10.62`; mỗi tầng
chiếm một khối 32 địa chỉ. Camera dùng `10.0.20.11`–`10.0.20.30`.

| VLAN / mạng | Vai trò | Dải mạng / địa chỉ Gateway |
|---|---|---|
| VLAN 10 | Cảm biến | `10.0.10.0/23`, Gateway `10.0.10.1` |
| VLAN 20 | Camera | `10.0.20.0/24`, Gateway `10.0.20.1` |
| VLAN 30 | Server | `10.0.30.0/24`, Gateway `10.0.30.1`, `srv=10.0.30.10` |
| Mạng ngoài mô phỏng | `gw` và `atk` | `192.168.100.0/24`, `gw=192.168.100.1`, `atk=192.168.100.100` |

`s1` gắn access VLAN 10/20/30 cho host tương ứng và trunk VLAN 10/20/30 trên
cổng tới `gw`. `gw-eth0` là trunk; `gw-eth0.10`, `.20`, `.30` là các sub-interface
Gateway. `gw-eth1` nối mạng ngoài. Server nối vào OVS, vì vậy traffic tới `srv`
đi qua Gateway.

### Cấu hình thực tế và các điểm cần lưu ý

- Băng thông link Mininet mặc định trong `Network/config.py` là **40 Mbps**, không
  phải 100 Mbps như một số tài liệu/sơ đồ cũ.
- `qos/qos.sh` cũng mặc định root HTB là **40mbit**. Bốn class hiện tại có
  `rate/ceil`: báo cháy `6/40 Mbit`, telemetry `4/40 Mbit`, camera `25/35 Mbit`,
  không tin cậy `2/15 Mbit`; các priority lần lượt 0, 1, 2, 3. Đây là cấu hình
  trong script, có thể thay bằng `QOS_ROOT_RATE` và `QOS_IFACE`.
- Một số README hoặc comment cũ có bảng QoS 100 Mbps và class rate khác. Khi chạy,
  giá trị trong `qos/qos.sh` và `qos/marks.nft` là cấu hình thực thi.
- `traffic/attack.py` giới hạn tối đa 20.000 pps và 300 giây. Một số comment cũ
  trong README hoặc docstring `run_matrix.py` còn nhắc mức trần 5.000 pps.
- `gateway_ai.py` là alias tương thích, chuyển tiếp sang `gateway_detector.py`.
  Detector hiện có đo RTT tới server mặc định `10.0.30.10` trừ khi dùng `--no-rtt`.
- Dữ liệu trong `edge_ai/old_synth/` là kết quả cũ từ dữ liệu tổng hợp; không dùng
  để khẳng định hiệu năng đo thật. `edge_ai/run_benchmark_report.py` in báo cáo
  số liệu được ghi sẵn trong script, không chạy lại phép đo.

## 2. Cấu trúc và vai trò từng mã nguồn

### 2.1 `Network/` – dựng topology Mininet

| Tệp | Chức năng |
|---|---|
| [`Network/topology.py`](Network/topology.py) | Điểm vào CLI. Kiểm tra môi trường, đối chiếu IP với Excel, tùy chọn `--reset`, dựng mạng, gọi cấu hình và kiểm thử, mở Mininet CLI. Các tùy chọn gồm `--test`, `--no-cli`, `--no-syncookies`, `--bw`, `--delay`, `--check-plan`, `--check-env`, `--reset`. |
| [`Network/config.py`](Network/config.py) | Nguồn cấu hình chung: 10 tầng, 30 cảm biến/tầng, 2 camera/tầng, VLAN, subnet, IP gateway/server/attacker, link 40 Mbps và 1 ms. |
| [`Network/ip_plan.py`](Network/ip_plan.py) | Sinh IP cảm biến/camera; `sensor_ips(floor)`, `camera_ip(n)` kiểm tra giới hạn và `check_plan(xlsx_path)` đối chiếu các sheet IP trong Excel bằng openpyxl. |
| [`Network/nodes.py`](Network/nodes.py) | Lớp `LinuxRouter`: bật `net.ipv4.ip_forward` khi cấu hình Gateway và tắt khi kết thúc. |
| [`Network/builder.py`](Network/builder.py) | Tạo Mininet, switch `s1`, `gw`, `srv`, `atk`, 10 host cảm biến, 20 host camera và các link `TCLink`; trả về danh sách node và IP alias. |
| [`Network/configure.py`](Network/configure.py) | Đặt tag access/trunk trên OVS; tạo sub-interface VLAN và địa chỉ Gateway; gán 29 IP phụ cho mỗi sensor host; tắt `rp_filter` và IPv6; có tùy chọn tắt TCP SYN cookies ở server. |
| [`Network/verify.py`](Network/verify.py) | Chạy ping kiểm tra cảm biến/camera/attacker/server, IP phụ và tag/trunk OVS; in kết luận `TAT CA DAT` hoặc lỗi. |

Các phép kiểm thử `--test` xác nhận kết nối và VLAN, không thay thế phép đo RTT
báo cháy/MQTT hoặc benchmark tải.

### 2.2 `traffic/` – sinh lưu lượng và điều phối kịch bản

| Tệp | Chức năng |
|---|---|
| [`traffic/normal_mqtt.py`](traffic/normal_mqtt.py) | Mỗi lần chạy đại diện cho một tầng: tạo 30 client MQTT với IP nguồn riêng, gửi telemetry QoS 1 theo chu kỳ và tùy chọn gửi một bản tin `FIRE_DETECTED`. Telemetry đặt DSCP 0; alarm dùng kết nối TCP riêng với DSCP 48/CS6 để QoS phân biệt được. Broker/port có thể đổi qua `MQTT_BROKER`, `MQTT_PORT`; các tham số CLI gồm `--floor`, `--duration`, `--telemetry-interval`, `--alarm-after`, `--alarm-index`. |
| [`traffic/camera_iperf.py`](traffic/camera_iperf.py) | Gửi một luồng UDP iperf3 tới server, mặc định `10.0.30.10:5201`, 4M, 60 giây; lưu JSON thô `iperf_<camera-id>.json` và nối metrics throughput, jitter, packet loss vào `camera_metrics.csv`. |
| [`traffic/attack.py`](traffic/attack.py) | Phát tải SYN hoặc UDP bằng hping3 tới IP/port đích được chỉ định. Yêu cầu target tường minh, tốc độ 1–20.000 pps, duration 1–300 giây; spoof tắt mặc định và cần cả `--spoof --allow-spoof`. Ghi mốc UTC, episode, rate và số gói hping (nếu đọc được) vào `attack_events.csv`. Chỉ dùng trong lab Mininet cô lập. |
| [`traffic/run_scenario.py`](traffic/run_scenario.py) | Hàm `run_scenario(net, ...)` chạy trong Mininet CLI hoặc được daemon gọi. Bật/tắt QoS tùy scenario; tự dựng Mosquitto và 20 iperf3 listeners; chạy 10 generator MQTT, 20 camera, ping DSCP probe và tùy chọn attack; dọn tiến trình sau lượt. Có `normal`, `attack_no_qos`, `attack_qos`, `attack_qos_edge_ai`; scenario cuối tự chạy `gateway_detector.py`. Ghi CSV/JSON/log và hỗ trợ dừng qua abort event. |
| [`traffic/mosquitto.conf`](traffic/mosquitto.conf) | Cấu hình lab cho listener MQTT port 1883 trên mọi địa chỉ và anonymous access; không phù hợp triển khai công khai. |
| [`traffic/README.md`](traffic/README.md) | Tài liệu module lưu lượng, lệnh CLI và các giới hạn an toàn của generator. |

`run_scenario.py` dùng một iperf3 server riêng cho mỗi camera ở các port 5201–5220,
tránh các luồng client đồng thời tranh một phiên server. Kịch bản thường chạy MQTT
broker và iperf3 trong namespace `srv`; topology riêng không tự khởi động broker.

### 2.3 `qos/` – phân lớp và xếp hàng

| Tệp | Chức năng |
|---|---|
| [`qos/marks.nft`](qos/marks.nft) | Chain prerouting `inet qos`: mặc định mark `0x13`; gán mark `0x10` cho sensor VLAN DSCP 48, `0x11` cho telemetry VLAN 10 còn lại, `0x12` cho camera VLAN 20, `0x13` cho traffic vào từ `gw-eth1`. |
| [`qos/qos.sh`](qos/qos.sh) | Script thao tác `start`, `check`, `show`, `stop` trên Gateway. `start` nạp riêng bảng nft QoS, cấu hình HTB trên `gw-eth0.30`, FQ-CoDel ở từng leaf và filter `fw` map mark sang class; không flush ruleset. Có thể đặt `QOS_IFACE`, `QOS_ROOT_RATE`, `QOS_NFT_FILE`. |
| [`qos/README.md`](qos/README.md) | Giải thích thiết kế QoS; một số thông số mô tả trong README này cũ hơn script hiện hành. |

QoS ưu tiên/định hình hàng đợi; **không tự phát hiện hoặc chặn toàn bộ traffic
tấn công**. Mark 0x10/0x11/0x12/0x13 tương ứng báo cháy/telemetry/camera/không
tin cậy. Chạy `show` khi có traffic để xem counters tăng đúng class.

### 2.4 `edge_ai/` – thu thập metadata, học máy và Gateway defense

| Tệp | Chức năng |
|---|---|
| [`edge_ai/features.py`](edge_ai/features.py) | Phân tích Ethernet, VLAN 802.1Q/802.1ad và IPv4 header; không đọc payload. `parse_frame` lấy source IP, IP length, protocol, TCP SYN không ACK. `WindowAggregator` gom cửa sổ 1 giây và tạo 4 đặc trưng lõi `packet_rate`, `byte_rate`, `syn_count`, `ip_dispersion` cùng 3 đặc trưng mở rộng `src_entropy`, `udp_ratio`, `avg_pkt_len`; lưu thêm thông tin IP nguồn ngoại vi. |
| [`edge_ai/collect_metadata.py`](edge_ai/collect_metadata.py) | Thu metadata từ một hoặc nhiều PCAP offline, socket `AF_PACKET` hoặc tshark. Chỉ thu ingress để hạn chế đếm trùng chiều ra; xuất CSV theo cửa sổ 1 giây. Chọn nguồn bằng `--pcap` hoặc `--iface`; `--backend raw|tshark`, `--duration`, `--out`. |
| [`edge_ai/build_dataset.py`](edge_ai/build_dataset.py) | Ghép CSV đặc trưng với nhật ký attack theo thời gian/episode. Cửa sổ không giao attack là nhãn 0; cửa sổ nằm trọn trong attack là nhãn 1; cửa sổ biên giao một phần bị loại. Xuất `label`, `attack_type`, `episode`; báo cảnh báo nếu không tạo được mẫu attack. |
| [`edge_ai/synth_data.py`](edge_ai/synth_data.py) | Sinh features và nhật ký attack tổng hợp để kiểm thử pipeline; không phải dữ liệu thu từ Mininet và không dùng như bằng chứng nghiệm thu. |
| [`edge_ai/train_model.py`](edge_ai/train_model.py) | Huấn luyện/so sánh Random Forest 4 và 7 đặc trưng, Decision Tree, Logistic Regression. Chia train/test theo `episode` bằng GroupShuffleSplit; tính accuracy, precision, recall, F1, FPR, latency, confusion matrix, feature importance và GroupKFold; lưu model, JSON cấu hình, biểu đồ và `results.json`. |
| [`edge_ai/gateway_detector.py`](edge_ai/gateway_detector.py) | Detector runtime tại Gateway. Đọc model; dùng các đặc trưng, kết hợp các heuristic ingress; mặc định kích hoạt sau 2 cửa sổ trên ngưỡng, nhả sau 3 cửa sổ dưới ngưỡng và thời gian giữ 10 giây. Tạo firewall nftables riêng `inet ddos` với whitelist nội bộ, rate-limit SYN/UDP ingress trên `gw-eth1`, blocklist IP có timeout; ghi `live_metrics.json` nguyên tử và có thể ghi CSV log. Mặc định đo RTT tới `10.0.30.10`; `--no-rtt` để tắt. |
| [`edge_ai/gateway_ai.py`](edge_ai/gateway_ai.py) | Tên entry point tương thích: import và gọi `gateway_detector.main()`. |
| [`edge_ai/evaluate_realtime.py`](edge_ai/evaluate_realtime.py) | Đánh giá detector đã làm mượt ở cấp episode: thời gian phát hiện, attack bị bỏ sót, false alarm trên episode bình thường, coverage và latency. |
| [`edge_ai/run_benchmark_report.py`](edge_ai/run_benchmark_report.py) | In báo cáo mẫu bằng các con số cố định trong mã; không đọc kết quả thực nghiệm hiện thời. |
| [`edge_ai/tests/test_collector.py`](edge_ai/tests/test_collector.py) | Tạo PCAP kiểm thử có số lượng packet biết trước và xác nhận parser/aggregator tạo đủ cửa sổ, kể cả cửa sổ rỗng. |
| [`edge_ai/README.md`](edge_ai/README.md), [`edge_ai/data/README.md`](edge_ai/data/README.md) | Tài liệu module, quy trình thu dữ liệu thật và lưu dataset. |

Detector ghi `source`, `status`, packet/SYN/UDP rates, xác suất, features,
blocked IPs, firewall state và thời gian vào JSON; Dashboard đọc file này để hiển
thị. Model mặc định nằm trong `edge_ai/models/`. Cần lưu ý model `.joblib` phải
tương thích phiên bản scikit-learn lúc huấn luyện.

Whitelist hiện gồm các dải VLAN cảm biến/camera/server, IP Gateway ngoài và
loopback. Firewall dùng bảng riêng `inet ddos`; không dùng `nft flush ruleset` vì
thao tác đó có thể xóa cả bảng QoS `inet qos`.

### 2.5 `Web/dashboard/` và `Web/experiments/` – giao diện, IPC và đo benchmark

| Tệp | Chức năng |
|---|---|
| [`Web/dashboard/dashboard.py`](Web/dashboard/dashboard.py) | Ứng dụng Streamlit. Đọc live JSON; hiển thị sơ đồ trạng thái các tầng, metrics packet/SYN/UDP, xác suất, RTT, firewall và blocked-IP log; đọc CSV trong `ket_qua_kiem_thu.zip`; có ba nút scenario và nút dừng. |
| [`Web/dashboard/dashboard_logic.py`](Web/dashboard/dashboard_logic.py) | Logic thuần Python dùng chung cho app/daemon: đọc, chuẩn hóa và phân loại live JSON; stale check; tạo SVG; history và blocked-IP log; ghi/đọc file lệnh, trạng thái và heartbeat cho daemon. Các đường dẫn live/IPC có thể đặt qua `LIVE_METRICS`, `LIVE_RTT`, `SCENARIO_CMD`, `SCENARIO_STATUS`. |
| [`Web/dashboard/simulate_live_metrics.py`](Web/dashboard/simulate_live_metrics.py) | Sinh JSON mô phỏng theo chu kỳ normal/attack/blocked để xem thử Dashboard. Bản ghi có `source=simulator`; Dashboard cảnh báo đây không phải dữ liệu thực nghiệm. |
| [`Web/dashboard/tests/test_dashboard_logic.py`](Web/dashboard/tests/test_dashboard_logic.py) | Test chuẩn hóa trạng thái, phân loại tier, stale data, Edge AI schema, history, blocked log, file IPC và SVG. |
| [`Web/dashboard/requirements.txt`](Web/dashboard/requirements.txt) | Thư viện giao diện: Streamlit, pandas, matplotlib. |
| [`Web/experiments/scenario_daemon.py`](Web/experiments/scenario_daemon.py) | Chạy bên trong tiến trình Mininet; polling file lệnh của Dashboard, gọi `traffic.run_scenario`, phát heartbeat/status và xử lý lệnh stop. Có thể khởi động detector cho scenario 3 hoặc monitor khi demo; đường dẫn lệnh AI mặc định trỏ tới `edge_ai/gateway_ai.py`. |
| [`Web/experiments/benchmark.py`](Web/experiments/benchmark.py) | Benchmark 3 scenario (bình thường, chưa AI+QoS, có AI+QoS; tùy chọn QoS-only), lặp nhiều lần. Thu ping DSCP 48 và DSCP 0, camera iperf metrics, attack events, live samples; phân tích RTT/loss/throughput/jitter/AI reaction, sinh CSV, Markdown và biểu đồ. Cũng có mode phân tích thư mục kết quả đã lưu. |
| [`Web/experiments/tests/test_benchmark_analyze.py`](Web/experiments/tests/test_benchmark_analyze.py) | Test phân tích benchmark với dữ liệu giả có đáp án; không phải kết quả đo thật. |
| [`Web/dashboard/preview/`](Web/dashboard/preview) | Ảnh xem trước sơ đồ các trạng thái bình thường, chờ dữ liệu, đang tấn công và đã chặn. |

Dashboard dùng mặc định `traffic/results/live_metrics.json`; realtime file phải
được ghi bởi detector hoặc simulator. IPC scenario mặc định dùng
`/tmp/scenario_cmd.json` và `/tmp/scenario_status.json`. Dashboard không có đối
tượng `net`, do đó daemon trong Mininet là cầu nối để chạy scenario.

### 2.6 `experiments/` ở thư mục gốc – công cụ đo và tổng hợp

| Tệp | Chức năng |
|---|---|
| [`experiments/benchmark.py`](experiments/benchmark.py) | Đọc `traffic/results/scenario_metrics.csv`, tổng hợp theo scenario/attack/rate; xuất bảng CSV/Markdown và biểu đồ RTT, mất gói; tùy chọn biểu đồ camera. `--window` phân tích riêng các cột `win_*`. |
| [`experiments/probe_rtt.py`](experiments/probe_rtt.py) | Đo RTT MQTT `PUBLISH→PUBACK` QoS 1 từ sensor host; bind IP cảm biến, đặt DSCP (48 mặc định), ghi từng mẫu CSV, summary CSV và live JSON; có timeout/loss. Đây là phép đo khác ping, phản ánh RTT MQTT. |
| [`experiments/run_matrix.py`](experiments/run_matrix.py) | Chạy ma trận scenario từ Mininet CLI, có thể resume theo manifest, lưu kết quả từng lượt vào `experiments/results/run_matrix_manifest.csv`; mặc định chạy thêm probe MQTT RTT. Theo code `_build_combinations`, scenario gồm `normal`, `attack_no_qos`, `attack_qos`, `attack_qos_edge_ai`; SYN rate 1000/5000/20000, UDP rate 2000/5000/12000. |
| [`experiments/results/run_matrix_manifest.csv`](experiments/results/run_matrix_manifest.csv) | Manifest kết quả ma trận đã lưu; các dòng hiện có chỉ phản ánh những lượt đã chạy, không chứng minh ma trận đầy đủ. |

`run_matrix.py` có docstring cũ mô tả ma trận nhỏ hơn thực tế. Danh sách rates và
scenario được tạo trong `_build_combinations()` mới là cấu hình đang chạy.

### 2.7 Thư viện và nội dung hỗ trợ

- [`requirements.txt`](requirements.txt): openpyxl, scapy, paho-mqtt, scikit-learn,
  pandas, matplotlib.
- [`Web/dashboard/requirements.txt`](Web/dashboard/requirements.txt): streamlit,
  pandas, matplotlib.
- [`Web/docss/so_do/build_architecture.py`](Web/docss/so_do/build_architecture.py):
  sinh sơ đồ kiến trúc Gateway ra SVG và draw.io; thử xuất PNG bằng Playwright/
  Chromium nếu môi trường có sẵn.
- [`docs/`](docs): quy hoạch IP, báo cáo, slide, hình minh họa và screenshot kiểm
  thử. Các tệp này là tài liệu/đầu ra, không phải mã runtime của topology.
- `traffic/results/`, `traffic/results_cu_18-11/`, `edge_ai/models/`,
  `edge_ai/old_synth/`: kết quả, model và dữ liệu lưu kèm repo; không phải các
  module Python thực thi chính.

## 3. Luồng dữ liệu giữa các module

### Lưu lượng và QoS

1. `Network/topology.py` dựng OVS, Gateway/router, server, attacker và host.
2. `normal_mqtt.py` tạo telemetry/alarm MQTT; `camera_iperf.py` tạo luồng camera;
   `attack.py` tạo tải trong lab.
3. `run_scenario.py` bật broker/listeners, sinh các luồng, thu ping và tùy chọn
   bật QoS hoặc Edge AI.
4. `marks.nft` đặt packet mark ở prerouting; `qos.sh` dùng tc/HTB và FQ-CoDel ở
   egress `gw-eth0.30`.

### Edge AI

```text
PCAP hoặc ingress tại Gateway
  → collect_metadata.py + features.py (cửa sổ 1 giây)
  → build_dataset.py + nhật ký attack
  → train_model.py (model và đánh giá)
  → gateway_detector.py / gateway_ai.py
  → nftables + live_metrics.json
  → Web/dashboard/dashboard.py
```

Đặc trưng lõi lấy từ header, không đọc payload. Tập dữ liệu cần giữ `episode`
riêng biệt để chia train/test theo lượt, tránh cửa sổ liền nhau bị rò rỉ giữa hai
tập. Cửa sổ ở biên attack bị loại vì nhãn không chắc chắn. Dataset tổng hợp chỉ
thích hợp kiểm tra pipeline; đánh giá cuối cần dùng capture/traffic Mininet thực.

### Điều khiển Dashboard

```text
Dashboard → /tmp/scenario_cmd.json
          → scenario_daemon.py (trong tiến trình Mininet)
          → traffic.run_scenario(...)
          → /tmp/scenario_status.json + heartbeat
          → Dashboard
```

Chỉ chạy một daemon/phiên Mininet cho một topology. Khi dashboard không thấy
heartbeat, các nút scenario bị khóa. `run_scenario` cũng có thể chạy trực tiếp
trong Mininet CLI mà không cần Dashboard.

## 4. Môi trường và cài đặt

Mininet, Open vSwitch, network namespace, `tc`, nftables và raw packet capture cần
môi trường Linux/Ubuntu. Cài các công cụ hệ thống cần cho topology và traffic:

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch iproute2 iperf3 mosquitto \
  nftables tcpdump tshark python3-venv python3-openpyxl python3-scapy \
  python3-paho-mqtt python3-sklearn
```

`tshark` chỉ cần nếu chọn collector backend tshark; `hping3` cần cho generator
attack. Cài thêm nếu máy chưa có:

```bash
sudo apt install -y hping3
```

Có thể cài thư viện Python từ repo trong virtualenv:

```bash
cd <REPO>
python3 -m venv --system-site-packages .venv
source .venv/bin/activate
pip install -r requirements.txt -r Web/dashboard/requirements.txt
```

Nếu topology chạy bằng Python của virtualenv, dùng đúng interpreter dưới quyền
root, ví dụ `sudo .venv/bin/python Network/topology.py`. Không cài bằng `sudo pip`
vào Python hệ thống Ubuntu; đảm bảo Python được gọi bởi `sudo` nhìn thấy đúng
Mininet và các package cần thiết.

## 5. Chạy, kiểm thử và phân tích

### Kiểm tra môi trường và topology

Từ thư mục gốc repo trên Ubuntu:

```bash
sudo systemctl start openvswitch-switch
sudo modprobe 8021q
sudo mn -c
sudo python3 Network/topology.py --check-env
sudo python3 Network/topology.py --test --no-cli
sudo python3 Network/topology.py
```

Lệnh cuối mở CLI `mininet>`. Thoát bằng `exit`; **không chạy `sudo mn -c` khi
topology đang hoạt động**. Có thể dùng `--bw 40`, `--delay 1ms`, `--test`,
`--no-cli`, `--no-syncookies`, `--check-plan <file.xlsx>` và `--reset` theo nhu
cầu. `--check-plan` đối chiếu Excel và không dựng mạng.

Trong Mininet CLI, kiểm tra node/interface/VLAN:

```text
mininet> nodes
mininet> links
mininet> gw ip -br addr
mininet> gw ip route
mininet> gw sysctl -n net.ipv4.ip_forward
mininet> sh ovs-vsctl show
mininet> gw bash <REPO>/qos/qos.sh check
```

Chạy một lượt traffic từ CLI (đường dẫn import tùy cwd; cách chèn repo root được
thể hiện trong hướng dẫn cuối tài liệu):

```text
mininet> py __import__('sys').path.insert(0, '..')
mininet> py __import__('traffic.run_scenario', fromlist=['run_scenario']).run_scenario(net, scenario='normal', duration=60)
```

### Kiểm thử Python

Các test hiện có chạy trực tiếp bằng Python:

```bash
python3 edge_ai/tests/test_collector.py
python3 Web/dashboard/tests/test_dashboard_logic.py
python3 Web/experiments/tests/test_benchmark_analyze.py
```

`Network/topology.py --test --no-cli` là kiểm tra tích hợp cần Linux/Mininet/
Open vSwitch; các test logic Dashboard và benchmark không cần dựng mạng.

### Thu thập, huấn luyện và đánh giá Edge AI

Collector có thể đọc PCAP:

```bash
python3 edge_ai/collect_metadata.py --pcap <pcap1> <pcap2> --out edge_ai/data/features.csv
```

Hoặc chạy trong namespace Gateway với đường dẫn tuyệt đối:

```text
mininet> gw python3 <REPO>/edge_ai/collect_metadata.py --iface gw-eth0 gw-eth1 --duration 120 --out <REPO>/edge_ai/data/features.csv
```

Sau khi có log attack do `traffic/attack.py` tạo, gán nhãn:

```bash
python3 edge_ai/build_dataset.py --features edge_ai/data/features.csv \
  --log traffic/results/attack_events.csv --episode <episode-duy-nhat> \
  --out edge_ai/data/dataset.csv
python3 edge_ai/train_model.py --data edge_ai/data/dataset.csv --outdir edge_ai/models
```

Tên episode phải duy nhất, thời gian capture phải bao phủ event; kiểm tra số mẫu
attack và cảnh báo của `build_dataset.py` trước khi train. `train_model.py` cần các
cột nhãn, episode và đặc trưng hợp lệ; không đưa các lượt nghiệm thu vào dữ liệu
huấn luyện. Có thể dùng `evaluate_realtime.py` để đánh giá detector đã làm mượt
trên các lượt test.

### Dashboard và benchmark

- Chạy giao diện từ repo root: `streamlit run Web/dashboard/dashboard.py`; mở
  `http://localhost:8501`.
- Muốn thử UI không có Gateway, chạy
  `python3 Web/dashboard/simulate_live_metrics.py`; Dashboard sẽ gắn cảnh báo dữ
  liệu mô phỏng.
- Benchmark giao diện: gọi `run_all(net, ...)` trong `Web/experiments/benchmark.py`
  tại Mininet CLI; phân tích thư mục kết quả độc lập:
  `python3 Web/experiments/benchmark.py analyze <thu_muc_ket_qua>`.
- Tổng hợp ping/scenario CSV:
  `python3 experiments/benchmark.py --results traffic/results --out experiments/results/summary`;
  thêm `--camera` để tạo biểu đồ camera, `--window` để dùng riêng cửa sổ attack.
- Ma trận nhiều lượt: import và gọi `run_matrix(net, ...)` từ Mininet CLI.

### Các file kết quả chính

| Đầu ra | Nội dung |
|---|---|
| `traffic/results/scenario_metrics.csv` | Scenario, trạng thái QoS, attack, RTT ping toàn lượt/cửa sổ, mất gói và trạng thái tiến trình. |
| `traffic/results/camera_metrics.csv` | Throughput, jitter, mất gói UDP và số packet từng camera. |
| `traffic/results/iperf_camXX.json` | Kết quả JSON thô của iperf3 camera. |
| `traffic/results/attack_events.csv` | Thời điểm, loại, rate, target và episode của attack; đầu vào gán nhãn. |
| `traffic/results/mqtt_*.log`, `cam*.log`, `ping_*.txt` | Log generator và ping mỗi scenario. |
| `traffic/results/live_metrics.json` | Trạng thái Edge AI hoặc simulator cho Dashboard. |
| `experiments/results/run_matrix_manifest.csv` | Manifest status, lỗi, RTT và các trường đo theo từng lượt ma trận. |
| `edge_ai/models/`, `edge_ai/results.json` và ảnh | Model, metadata model, đánh giá và biểu đồ huấn luyện. |
| `ket_qua_kiem_thu.zip` | Dashboard đọc các CSV `scenario_metrics.csv`, `camera_metrics.csv`, `attack_events.csv`, `run_matrix_manifest.csv` nếu các file có trong ZIP. |

## 6. Xử lý sự cố và lưu ý vận hành

| Hiện tượng | Hướng kiểm tra |
|---|---|
| OVS không sẵn sàng / `ovs-vsctl` lỗi | `sudo systemctl start openvswitch-switch`; xem `sudo systemctl status openvswitch-switch`. |
| Interface hoặc PID Mininet còn sót | Chỉ sau khi đã dừng topology, chạy `sudo mn -c` rồi khởi động lại. |
| Không tạo được VLAN sub-interface | `sudo modprobe 8021q`; kiểm tra trunk VLAN trên OVS. |
| Ping giữa VLAN không qua | Kiểm tra `gw ip route`, `net.ipv4.ip_forward`, địa chỉ VLAN Gateway, tag/trunk OVS. |
| `qos.sh check` lỗi | Chạy `gw bash <REPO>/qos/qos.sh show`; kiểm tra `gw-eth0.30`, `tc`, `nft` và quyền root trong namespace. |
| Không thấy dữ liệu live | Kiểm tra tiến trình detector/simulator và cùng đường dẫn file với `LIVE_METRICS`; kiểm tra lỗi model/firewall trong log. |
| Dashboard báo dữ liệu mô phỏng | File được ghi bởi `simulate_live_metrics.py`; dừng simulator trước khi chạy detector thật. Chỉ nên có một writer live JSON. |
| Dashboard báo stale / không thấy daemon | Kiểm tra daemon trong CLI Mininet, file status/heartbeat và namespace/filesystem có dùng chung đường dẫn không. |
| Không thấy RTT | `gateway_detector` đo RTT mặc định; nếu chạy `--no-rtt`, live JSON không có số đo. Có thể tách phép đo ping hoặc MQTT probe. |
| MQTT từ host sensor bị từ chối | Dùng cấu hình `traffic/mosquitto.conf`; Mosquitto 2.x mặc định có thể chỉ nhận kết nối localhost/từ chối anonymous. `run_scenario.py` tự tạo cấu hình lab riêng. |
| Model không nạp | Xác nhận `edge_ai/models/edge_ai_model.joblib` hoặc `rf_edge.joblib` tồn tại; kiểm tra phiên bản scikit-learn. |
| `build_dataset.py` không có cửa sổ attack | Capture và attack phải trùng thời gian; log phải có start/end hợp lệ; dùng `--episode` duy nhất khi features không chứa cột episode. |

`scenario_daemon.py` có thể tự khởi chạy AI cho scenario thứ ba và tùy chọn chạy
monitor ở các scenario demo. Nếu đồng thời khởi chạy detector riêng ở Tab 2 theo
hướng dẫn dưới đây, cần tránh để hai tiến trình cùng quản lý bảng `inet ddos` hoặc
cùng ghi `live_metrics.json`. Không chạy hai writer cùng lúc; khi thao tác bằng
Dashboard, để daemon quản lý AI cho scenario tương ứng hoặc cấu hình tiến trình
monitor sao cho không tạo detector thứ hai.

Chỉ tạo traffic attack trên topology Mininet cô lập và target thuộc mạng lab; không
trỏ generator vào mạng/thiết bị bên ngoài. Chỉ chạy một topology Mininet tại một
thời điểm trên cùng máy.

## 7. Lệnh chạy thực nghiệm Mininet (hướng dẫn dùng chung mọi máy)

Thực hiện các lệnh sau trên Ubuntu/Linux. Ở cả ba terminal, chuyển về đúng thư mục
gốc repo trước khi chạy để `$PWD` trỏ tới đường dẫn hiện tại trên máy đó. Đừng thay
`$PWD` bằng đường dẫn cứng của máy khác.

### Bước 0 – dọn phiên Mininet cũ

Chạy trước khi bắt đầu lượt mới và chỉ khi không còn topology đang chạy:

```bash
sudo mn -c
```

### Tab 1 – dựng topology và bật scenario daemon

```bash
cd <REPO>
sudo python3 Network/topology.py
```

Khi thấy dấu nhắc `mininet>`, nhập:

```text
mininet> py __import__('sys').path.insert(0, __import__('os').getcwd())
mininet> py __import__('Web.experiments.scenario_daemon', fromlist=['serve']).serve(net)
```

Giữ Tab 1 mở trong suốt lượt. Daemon sẽ nhận lệnh Dashboard và điều phối
`traffic/run_scenario.py`.

### Tab 2 – chạy Edge AI trong namespace `gw`

Mở terminal thứ hai, tại thư mục gốc repo:

```bash
cd <REPO>
REPO_DIR="$PWD" && GW_PID=$(pgrep -f "mininet:gw" | head -n 1) && echo "GW_PID=$GW_PID" && sudo nsenter -t "$GW_PID" -n python3 "$REPO_DIR/edge_ai/gateway_ai.py" --iface gw-eth0 gw-eth1 --firewall nftables --state-file "$REPO_DIR/traffic/results/live_metrics.json" 2>&1 | tee /tmp/gw_ai_live.log
```

Thành công khi `GW_PID` là PID hợp lệ của node `mininet:gw`, nftables khởi tạo
được, detector tiếp tục ghi log và file trạng thái được cập nhật. Nếu chọn để
scenario daemon tự quản lý Edge AI khi bấm scenario trên Dashboard, không chạy
thêm detector thứ hai ở Tab 2.

### Tab 3 – khởi chạy Web Dashboard

Mở terminal thứ ba, tại thư mục gốc repo:

```bash
cd <REPO>
LIVE_METRICS="$PWD/traffic/results/live_metrics.json" streamlit run Web/dashboard/dashboard.py
```

Mở `http://localhost:8501`. Trong sidebar kiểm tra đường dẫn `live_metrics.json`
đang trỏ tới `<REPO>/traffic/results/live_metrics.json`. Chọn scenario trên
Dashboard và quan sát sơ đồ, packet chart, RTT, firewall và IP bị chặn. Dashboard
chỉ kích hoạt được scenario khi daemon ở Tab 1 còn heartbeat.

| Tab/bước | Vai trò | Vận hành |
|---|---|---|
| Bước 0 | Dọn Mininet cũ | Chạy trước lượt mới; không chạy khi mạng đang hoạt động. |
| Tab 1 | Dựng mạng và scenario daemon | Giữ mở; nhập hai lệnh `py` tại `mininet>`. |
| Tab 2 | Detector và nftables ở `gw` | Dùng PID namespace Gateway; tránh chạy trùng detector do daemon quản lý. |
| Tab 3 | Dashboard Streamlit | Mở `localhost:8501`, xác nhận live file và dùng nút scenario. |
