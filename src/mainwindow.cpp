#include "mainwindow.hpp"

#include <QDialog>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QSplitter>
#include <QVBoxLayout>

CaptureWorker::CaptureWorker(QString iface, QString bpf, QObject* parent)
    : QThread(parent), iface_(std::move(iface)), bpf_(std::move(bpf)) {}

void CaptureWorker::requestStop() { stop_.store(true); }

void CaptureWorker::run() {
    try {
        packetlens::captureLive(iface_.toStdString(), 0, bpf_.toStdString(), &stop_,
                                [this](const packetlens::DecodedPacket& p) { emit packetCaptured(p); });
    } catch (const std::exception& e) {
        emit captureError(QString::fromUtf8(e.what()));
    }
}

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle("packetlens — Packet Sniffer & .pcap Analyzer");
    resize(1280, 800);
    qRegisterMetaType<packetlens::DecodedPacket>("packetlens::DecodedPacket");

    auto* central = new QWidget(this);
    auto* root = new QVBoxLayout(central);

    auto* bar = new QHBoxLayout();
    ifaceBox_ = new QComboBox(this);
    try {
        for (const auto& [name, desc] : packetlens::listCaptureDevices()) {
            ifaceBox_->addItem(QString::fromStdString(name));
        }
    } catch (...) {}
    bpfEdit_ = new QLineEdit(this);
    bpfEdit_->setPlaceholderText("BPF filter (e.g., tcp port 443)");

    auto* openBtn = new QPushButton("Open .pcap", this);
    auto* startBtn = new QPushButton("Start Live", this);
    auto* stopBtn = new QPushButton("Stop", this);
    auto* streamsBtn = new QPushButton("Streams", this);

    bar->addWidget(new QLabel("Interface:", this));
    bar->addWidget(ifaceBox_);
    bar->addWidget(bpfEdit_, 1);
    bar->addWidget(openBtn);
    bar->addWidget(startBtn);
    bar->addWidget(stopBtn);
    bar->addWidget(streamsBtn);
    root->addLayout(bar);

    auto* vsplit = new QSplitter(Qt::Vertical, this);
    table_ = new QTableWidget(0, 6, vsplit);
    table_->setHorizontalHeaderLabels({"#", "Time", "Protocol", "Source", "Destination", "Info / Len"});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);

    auto* bsplit = new QSplitter(Qt::Horizontal, vsplit);
    protoTree_ = new QTreeWidget(bsplit);
    protoTree_->setHeaderLabels({"Field", "Value"});
    hexView_ = new QPlainTextEdit(bsplit);
    hexView_->setReadOnly(true);

    vsplit->setStretchFactor(0, 2);
    vsplit->setStretchFactor(1, 1);
    root->addWidget(vsplit, 1);
    setCentralWidget(central);

    connect(openBtn, &QPushButton::clicked, this, &MainWindow::onOpenPcap);
    connect(startBtn, &QPushButton::clicked, this, &MainWindow::onStartLive);
    connect(stopBtn, &QPushButton::clicked, this, &MainWindow::onStopLive);
    connect(streamsBtn, &QPushButton::clicked, this, &MainWindow::onShowStreams);
    connect(table_, &QTableWidget::itemSelectionChanged, this, &MainWindow::onRowSelected);
}

MainWindow::~MainWindow() { onStopLive(); }

void MainWindow::onOpenPcap() {
    QString path = QFileDialog::getOpenFileName(this, "Open PCAP File", "", "PCAP Files (*.pcap *.pcapng);;All Files (*)");
    if (path.isEmpty()) return;
    table_->setRowCount(0);
    packets_.clear();
    reassembler_ = packetlens::StreamReassembler{};
    try {
        packetlens::readPcapFile(path.toStdString(), bpfEdit_->text().toStdString(),
                                 [this](const packetlens::DecodedPacket& p) { onPacketReceived(p); });
    } catch (const std::exception& e) {
        QMessageBox::warning(this, "Open PCAP Failed", e.what());
    }
}

void MainWindow::onStartLive() {
    onStopLive();
    table_->setRowCount(0);
    packets_.clear();
    reassembler_ = packetlens::StreamReassembler{};
    worker_ = new CaptureWorker(ifaceBox_->currentText(), bpfEdit_->text(), this);
    connect(worker_, &CaptureWorker::packetCaptured, this, &MainWindow::onPacketReceived);
    connect(worker_, &CaptureWorker::captureError, this,
            [this](const QString& err) { QMessageBox::warning(this, "Capture Error", err); });
    worker_->start();
}

void MainWindow::onStopLive() {
    if (worker_) {
        worker_->requestStop();
        worker_->wait(2000);
        delete worker_;
        worker_ = nullptr;
    }
}

void MainWindow::onPacketReceived(const packetlens::DecodedPacket& pkt) {
    packets_.push_back(pkt);
    reassembler_.ingest(pkt);
    int row = table_->rowCount();
    table_->insertRow(row);
    QString src = QString::fromStdString(pkt.srcIp + (pkt.srcPort ? ":" + std::to_string(pkt.srcPort) : ""));
    QString dst = QString::fromStdString(pkt.dstIp + (pkt.dstPort ? ":" + std::to_string(pkt.dstPort) : ""));
    QString info = QString("len=%1 %2").arg(pkt.wireLen).arg(QString::fromStdString(pkt.tcpFlags));
    table_->setItem(row, 0, new QTableWidgetItem(QString::number(pkt.index)));
    table_->setItem(row, 1, new QTableWidgetItem(QString::fromStdString(packetlens::formatTimestamp(pkt.tsSec, pkt.tsUsec))));
    table_->setItem(row, 2, new QTableWidgetItem(QString::fromStdString(pkt.proto)));
    table_->setItem(row, 3, new QTableWidgetItem(src));
    table_->setItem(row, 4, new QTableWidgetItem(dst));
    table_->setItem(row, 5, new QTableWidgetItem(info));
}

void MainWindow::onRowSelected() {
    auto items = table_->selectedItems();
    if (items.isEmpty()) return;
    size_t idx = static_cast<size_t>(items.first()->row());
    if (idx >= packets_.size()) return;
    const auto& p = packets_[idx];

    protoTree_->clear();
    auto* frameNode = new QTreeWidgetItem(protoTree_, {"Frame", QString("%1 bytes").arg(p.wireLen)});
    new QTreeWidgetItem(frameNode, {"Protocol", QString::fromStdString(p.proto)});
    new QTreeWidgetItem(frameNode, {"Source", QString::fromStdString(p.srcIp)});
    new QTreeWidgetItem(frameNode, {"Destination", QString::fromStdString(p.dstIp)});
    if (p.srcPort || p.dstPort) {
        new QTreeWidgetItem(frameNode, {"Ports", QString("%1 -> %2").arg(p.srcPort).arg(p.dstPort)});
    }
    if (!p.tcpFlags.empty()) new QTreeWidgetItem(frameNode, {"TCP Flags", QString::fromStdString(p.tcpFlags)});
    protoTree_->expandAll();

    hexView_->setPlainText(QString::fromStdString(packetlens::formatAsciiPreview(p.payload, 1024)));
}

void MainWindow::onShowStreams() {
    QDialog dlg(this);
    dlg.setWindowTitle("Reassembled TCP/UDP Streams");
    dlg.resize(780, 520);
    auto* lay = new QVBoxLayout(&dlg);
    auto* text = new QPlainTextEdit(&dlg);
    text->setReadOnly(true);
    QString out;
    for (const auto& s : reassembler_.listStreams()) {
        out += QString("=== %1 %2 <-> %3 (%4 pkts, %5 bytes) ===\n%6\n\n")
                   .arg(QString::fromStdString(s.proto))
                   .arg(QString::fromStdString(s.endpointA))
                   .arg(QString::fromStdString(s.endpointB))
                   .arg(s.packetCount)
                   .arg(s.data.size())
                   .arg(QString::fromStdString(packetlens::formatAsciiPreview(s.data, 512)));
    }
    text->setPlainText(out.isEmpty() ? "(no TCP/UDP streams captured yet)" : out);
    lay->addWidget(text);
    dlg.exec();
}
