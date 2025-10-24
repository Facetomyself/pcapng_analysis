from typing import List

from PyQt5 import QtCore, QtWidgets
import pyqtgraph as pg

from ..domain.models import PacketSummary
from ..infrastructure.pcapng_reader import PcapngReader
from ..application.analyzers import (
    build_capture_summary,
    packets_per_second,
    bytes_per_second,
    protocol_breakdown,
    top_endpoints,
    ip_proto_name,
    eth_type_name,
    analyze_tcp,
    analyze_udp,
    analyze_network_issues,
)


class ReaderWorker(QtCore.QThread):
    finished = QtCore.pyqtSignal(list)
    failed = QtCore.pyqtSignal(str)

    def __init__(self, path: str):
        super().__init__()
        self.path = path

    def run(self):
        try:
            reader = PcapngReader(self.path)
            packets = list(reader.read())
            self.finished.emit(packets)
        except Exception as ex:
            self.failed.emit(str(ex))


class MainWindow(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PCAPNG 分析器")
        self.setMinimumSize(900, 600)
        self.resize(1200, 800)

        self.packets: List[PacketSummary] = []

        self._init_menu()
        self._init_central()

    def _init_menu(self):
        open_action = QtWidgets.QAction("打开...", self)
        open_action.triggered.connect(self.open_file)
        exit_action = QtWidgets.QAction("退出", self)
        exit_action.triggered.connect(self.close)

        menubar = self.menuBar()
        file_menu = menubar.addMenu("文件")
        file_menu.addAction(open_action)
        file_menu.addSeparator()
        file_menu.addAction(exit_action)

    def _init_central(self):
        central = QtWidgets.QWidget(self)
        layout = QtWidgets.QVBoxLayout(central)

        # Summary
        self.summary_group = QtWidgets.QGroupBox("概要")
        form = QtWidgets.QFormLayout()
        self.lbl_total_packets = QtWidgets.QLabel("0")
        self.lbl_total_bytes = QtWidgets.QLabel("0")
        self.lbl_duration = QtWidgets.QLabel("0 s")
        self.lbl_time_range = QtWidgets.QLabel("-")
        form.addRow("数据包数", self.lbl_total_packets)
        form.addRow("总字节数", self.lbl_total_bytes)
        form.addRow("持续时间", self.lbl_duration)
        form.addRow("时间范围", self.lbl_time_range)
        self.summary_group.setLayout(form)

        # Tabs
        self.tabs = QtWidgets.QTabWidget()

        # Time series tab with splitter (elastic)
        self.tab_time = QtWidgets.QWidget()
        vbox_time = QtWidgets.QVBoxLayout(self.tab_time)
        self.plot_packets = pg.PlotWidget(title="每秒数据包数")
        self.plot_bytes = pg.PlotWidget(title="每秒字节数")
        self.plot_packets.setSizePolicy(QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Expanding)
        self.plot_bytes.setSizePolicy(QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Expanding)
        self.plot_packets.setMinimumHeight(150)
        self.plot_bytes.setMinimumHeight(150)
        split = QtWidgets.QSplitter(QtCore.Qt.Vertical)
        split.addWidget(self.plot_packets)
        split.addWidget(self.plot_bytes)
        split.setStretchFactor(0, 1)
        split.setStretchFactor(1, 1)
        vbox_time.addWidget(split)
        self.tabs.addTab(self.tab_time, "时间序列")

        # Protocols tab
        self.tab_proto = QtWidgets.QWidget()
        vbox_proto = QtWidgets.QVBoxLayout(self.tab_proto)
        self.plot_proto = pg.PlotWidget(title="协议分布")
        vbox_proto.addWidget(self.plot_proto)
        self.tabs.addTab(self.tab_proto, "协议")

        # Endpoints tab
        self.tab_eps = QtWidgets.QWidget()
        vbox_eps = QtWidgets.QVBoxLayout(self.tab_eps)
        self.table_eps = QtWidgets.QTableWidget()
        self.table_eps.setColumnCount(2)
        self.table_eps.setHorizontalHeaderLabels(["端点", "总字节数"])
        self.table_eps.horizontalHeader().setStretchLastSection(True)
        self.table_eps.setSizePolicy(QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Expanding)
        self.table_eps.setMinimumHeight(200)
        vbox_eps.addWidget(self.table_eps)
        self.tabs.addTab(self.tab_eps, "端点")

        # Deep analysis tab (scrollable)
        self.tab_deep = QtWidgets.QWidget()
        vbox_deep_outer = QtWidgets.QVBoxLayout(self.tab_deep)
        self.scroll_deep = QtWidgets.QScrollArea()
        self.scroll_deep.setWidgetResizable(True)
        deep_container = QtWidgets.QWidget()
        vbox_deep = QtWidgets.QVBoxLayout(deep_container)

        # TCP group
        self.grp_tcp = QtWidgets.QGroupBox("TCP 分析")
        form_tcp = QtWidgets.QFormLayout()
        self.lbl_tcp_total_segments = QtWidgets.QLabel("0")
        self.lbl_tcp_total_conns = QtWidgets.QLabel("0")
        self.lbl_tcp_handshake_ok = QtWidgets.QLabel("0")
        self.lbl_tcp_no_synack = QtWidgets.QLabel("0")
        self.lbl_tcp_no_final_ack = QtWidgets.QLabel("0")
        self.lbl_tcp_syn_retx = QtWidgets.QLabel("0")
        self.lbl_tcp_data_retx = QtWidgets.QLabel("0")
        self.lbl_tcp_retx_rate = QtWidgets.QLabel("0.0%")
        self.lbl_tcp_resets = QtWidgets.QLabel("0")
        self.lbl_tcp_graceful = QtWidgets.QLabel("0")
        self.lbl_tcp_incomplete = QtWidgets.QLabel("0")
        form_tcp.addRow("总段数", self.lbl_tcp_total_segments)
        form_tcp.addRow("连接总数", self.lbl_tcp_total_conns)
        form_tcp.addRow("握手成功", self.lbl_tcp_handshake_ok)
        form_tcp.addRow("无 SYN-ACK", self.lbl_tcp_no_synack)
        form_tcp.addRow("无最后 ACK", self.lbl_tcp_no_final_ack)
        form_tcp.addRow("SYN 重传", self.lbl_tcp_syn_retx)
        form_tcp.addRow("数据重传", self.lbl_tcp_data_retx)
        form_tcp.addRow("重传率", self.lbl_tcp_retx_rate)
        form_tcp.addRow("RST 数", self.lbl_tcp_resets)
        form_tcp.addRow("优雅断开", self.lbl_tcp_graceful)
        form_tcp.addRow("不完整断开", self.lbl_tcp_incomplete)
        self.tbl_tcp_retx = QtWidgets.QTableWidget()
        self.tbl_tcp_retx.setColumnCount(2)
        self.tbl_tcp_retx.setHorizontalHeaderLabels(["源地址", "重传包数"])
        self.tbl_tcp_retx.horizontalHeader().setStretchLastSection(True)
        self.tbl_tcp_retx.setSizePolicy(QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Expanding)
        self.tbl_tcp_retx.setMinimumHeight(200)
        tcp_box_layout = QtWidgets.QVBoxLayout()
        tcp_box_layout.addLayout(form_tcp)
        tcp_box_layout.addWidget(QtWidgets.QLabel("重传最多的源"))
        tcp_box_layout.addWidget(self.tbl_tcp_retx)
        tcp_box_layout.setStretch(0, 0)
        tcp_box_layout.setStretch(1, 0)
        tcp_box_layout.setStretch(2, 1)
        self.grp_tcp.setLayout(tcp_box_layout)

        # UDP group
        self.grp_udp = QtWidgets.QGroupBox("UDP 分析")
        form_udp = QtWidgets.QFormLayout()
        self.lbl_udp_total = QtWidgets.QLabel("0")
        self.lbl_udp_flows = QtWidgets.QLabel("0")
        self.lbl_udp_mb_packets = QtWidgets.QLabel("0")
        self.lbl_udp_mb_ratio = QtWidgets.QLabel("0.0%")
        form_udp.addRow("报文总数", self.lbl_udp_total)
        form_udp.addRow("会话对数", self.lbl_udp_flows)
        form_udp.addRow("组播/广播包", self.lbl_udp_mb_packets)
        form_udp.addRow("组播/广播占比", self.lbl_udp_mb_ratio)
        self.tbl_udp_ports = QtWidgets.QTableWidget()
        self.tbl_udp_ports.setColumnCount(2)
        self.tbl_udp_ports.setHorizontalHeaderLabels(["端口", "报文数"])
        self.tbl_udp_ports.horizontalHeader().setStretchLastSection(True)
        self.tbl_udp_ports.setSizePolicy(QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Expanding)
        self.tbl_udp_ports.setMinimumHeight(200)
        udp_box_layout = QtWidgets.QVBoxLayout()
        udp_box_layout.addLayout(form_udp)
        udp_box_layout.addWidget(QtWidgets.QLabel("Top UDP 端口"))
        udp_box_layout.addWidget(self.tbl_udp_ports)
        udp_box_layout.setStretch(0, 0)
        udp_box_layout.setStretch(1, 0)
        udp_box_layout.setStretch(2, 1)
        self.grp_udp.setLayout(udp_box_layout)

        # Issues group
        self.grp_issues = QtWidgets.QGroupBox("网络问题")
        form_issue = QtWidgets.QFormLayout()
        self.lbl_total_frames = QtWidgets.QLabel("0")
        self.lbl_l2_bc = QtWidgets.QLabel("0")
        self.lbl_l2_mc = QtWidgets.QLabel("0")
        self.lbl_l3_bc = QtWidgets.QLabel("0")
        self.lbl_l3_mc = QtWidgets.QLabel("0")
        self.lbl_arp = QtWidgets.QLabel("0")
        self.lbl_tcp_retx_rate_issue = QtWidgets.QLabel("0.0%")
        self.lbl_high_broadcast = QtWidgets.QLabel("否")
        self.lbl_heavy_loss = QtWidgets.QLabel("否")
        self.txt_issue_notes = QtWidgets.QTextEdit()
        self.txt_issue_notes.setReadOnly(True)
        form_issue.addRow("总帧数", self.lbl_total_frames)
        form_issue.addRow("L2 广播", self.lbl_l2_bc)
        form_issue.addRow("L2 组播", self.lbl_l2_mc)
        form_issue.addRow("L3 广播", self.lbl_l3_bc)
        form_issue.addRow("L3 组播", self.lbl_l3_mc)
        form_issue.addRow("ARP 包", self.lbl_arp)
        form_issue.addRow("TCP 重传率", self.lbl_tcp_retx_rate_issue)
        form_issue.addRow("广播比例高", self.lbl_high_broadcast)
        form_issue.addRow("重传率高", self.lbl_heavy_loss)
        issue_box_layout = QtWidgets.QVBoxLayout()
        issue_box_layout.addLayout(form_issue)
        issue_box_layout.addWidget(QtWidgets.QLabel("备注"))
        issue_box_layout.addWidget(self.txt_issue_notes)
        self.grp_issues.setLayout(issue_box_layout)

        vbox_deep.addWidget(self.grp_tcp)
        vbox_deep.addWidget(self.grp_udp)
        vbox_deep.addWidget(self.grp_issues)
        vbox_deep.setSpacing(12)
        vbox_deep.setStretch(0, 1)
        vbox_deep.setStretch(1, 1)
        vbox_deep.setStretch(2, 1)

        self.scroll_deep.setWidget(deep_container)
        vbox_deep_outer.addWidget(self.scroll_deep)
        self.tabs.addTab(self.tab_deep, "深入分析")

        layout.addWidget(self.summary_group)
        layout.addWidget(self.tabs)
        layout.setStretch(0, 0)
        layout.setStretch(1, 1)
        self.setCentralWidget(central)

    def open_file(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "选择 pcapng 文件", "", "pcapng 文件 (*.pcapng)")
        if not path:
            return
        self.statusBar().showMessage(f"正在读取: {path}")
        self._start_reader(path)

    def _start_reader(self, path: str):
        self.worker = ReaderWorker(path)
        self.worker.finished.connect(self._on_packets_loaded)
        self.worker.failed.connect(self._on_reader_failed)
        self.worker.start()

    def _on_reader_failed(self, message: str):
        self.statusBar().showMessage("")
        QtWidgets.QMessageBox.critical(self, "读取失败", message)

    def _on_packets_loaded(self, packets: List[PacketSummary]):
        self.statusBar().showMessage("")
        self.packets = packets
        self._refresh_summary()
        self._refresh_time_plots()
        self._refresh_protocols()
        self._refresh_endpoints()
        self._refresh_deep_analysis()

    def _refresh_summary(self):
        summary = build_capture_summary(self.packets)
        self.lbl_total_packets.setText(str(summary.total_packets))
        self.lbl_total_bytes.setText(str(summary.total_bytes))
        self.lbl_duration.setText(f"{summary.duration_sec:.3f} s")
        if summary.start_time is not None and summary.end_time is not None:
            self.lbl_time_range.setText(f"{summary.start_time:.6f} -> {summary.end_time:.6f}")
        else:
            self.lbl_time_range.setText("-")

    def _refresh_time_plots(self):
        self.plot_packets.clear()
        self.plot_bytes.clear()
        pps = packets_per_second(self.packets, bin_size=1.0)
        bps = bytes_per_second(self.packets, bin_size=1.0)
        if pps:
            x1 = [t for t, _ in pps]
            y1 = [v for _, v in pps]
            self.plot_packets.plot(x1, y1, pen=pg.mkPen('c', width=2), symbol=None)
        if bps:
            x2 = [t for t, _ in bps]
            y2 = [v for _, v in bps]
            self.plot_bytes.plot(x2, y2, pen=pg.mkPen('m', width=2), symbol=None)

    def _refresh_protocols(self):
        self.plot_proto.clear()
        data = protocol_breakdown(self.packets)
        if not data:
            return
        names = [name for name, _ in data]
        values = [cnt for _, cnt in data]
        x = list(range(len(values)))
        bg = pg.BarGraphItem(x=x, height=values, width=0.6, brush='d')
        self.plot_proto.addItem(bg)
        ax = self.plot_proto.getAxis('bottom')
        ax.setTicks([list(zip(x, names))])

    def _refresh_endpoints(self):
        top = top_endpoints(self.packets, top_n=20)
        self.table_eps.setRowCount(len(top))
        for row, (ep, bytes_) in enumerate(top):
            self.table_eps.setItem(row, 0, QtWidgets.QTableWidgetItem(ep))
            self.table_eps.setItem(row, 1, QtWidgets.QTableWidgetItem(str(bytes_)))

    def _refresh_deep_analysis(self):
        tcp = analyze_tcp(self.packets)
        udp = analyze_udp(self.packets)
        issues = analyze_network_issues(self.packets, tcp)

        # TCP
        self.lbl_tcp_total_segments.setText(str(tcp.total_segments))
        self.lbl_tcp_total_conns.setText(str(tcp.total_connections))
        self.lbl_tcp_handshake_ok.setText(str(tcp.handshakes_ok))
        self.lbl_tcp_no_synack.setText(str(tcp.handshakes_no_synack))
        self.lbl_tcp_no_final_ack.setText(str(tcp.handshakes_no_final_ack))
        self.lbl_tcp_syn_retx.setText(str(tcp.syn_retransmissions))
        self.lbl_tcp_data_retx.setText(str(tcp.data_retransmissions))
        self.lbl_tcp_retx_rate.setText(f"{tcp.retransmission_rate*100:.2f}%")
        self.lbl_tcp_resets.setText(str(tcp.resets))
        self.lbl_tcp_graceful.setText(str(tcp.graceful_teardowns))
        self.lbl_tcp_incomplete.setText(str(tcp.incomplete_teardowns))
        self.tbl_tcp_retx.setRowCount(len(tcp.top_retx_endpoints))
        for i, (src, count) in enumerate(tcp.top_retx_endpoints):
            self.tbl_tcp_retx.setItem(i, 0, QtWidgets.QTableWidgetItem(str(src)))
            self.tbl_tcp_retx.setItem(i, 1, QtWidgets.QTableWidgetItem(str(count)))

        # UDP
        self.lbl_udp_total.setText(str(udp.total_datagrams))
        self.lbl_udp_flows.setText(str(udp.total_flows))
        self.lbl_udp_mb_packets.setText(str(udp.multicast_broadcast_packets))
        self.lbl_udp_mb_ratio.setText(f"{udp.multicast_broadcast_ratio*100:.2f}%")
        self.tbl_udp_ports.setRowCount(len(udp.top_ports))
        for i, (port, cnt) in enumerate(udp.top_ports):
            self.tbl_udp_ports.setItem(i, 0, QtWidgets.QTableWidgetItem(str(port)))
            self.tbl_udp_ports.setItem(i, 1, QtWidgets.QTableWidgetItem(str(cnt)))

        # Issues
        self.lbl_total_frames.setText(str(issues.total_frames))
        self.lbl_l2_bc.setText(str(issues.l2_broadcast_packets))
        self.lbl_l2_mc.setText(str(issues.l2_multicast_packets))
        self.lbl_l3_bc.setText(str(issues.l3_broadcast_packets))
        self.lbl_l3_mc.setText(str(issues.l3_multicast_packets))
        self.lbl_arp.setText(str(issues.arp_packets))
        self.lbl_tcp_retx_rate_issue.setText(f"{issues.tcp_retransmission_rate*100:.2f}%")
        self.lbl_high_broadcast.setText("是" if issues.high_broadcast else "否")
        self.lbl_heavy_loss.setText("是" if issues.heavy_loss else "否")
        self.txt_issue_notes.setPlainText("\n".join(issues.notes))

