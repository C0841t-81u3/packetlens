#pragma once

#include "packetlens/capture.hpp"

#include <QComboBox>
#include <QLineEdit>
#include <QMainWindow>
#include <QPlainTextEdit>
#include <QTableWidget>
#include <QThread>
#include <QTreeWidget>
#include <atomic>
#include <vector>

class CaptureWorker : public QThread {
    Q_OBJECT
public:
    CaptureWorker(QString iface, QString bpf, QObject* parent = nullptr);
    void requestStop();

signals:
    void packetCaptured(const packetlens::DecodedPacket& pkt);
    void captureError(const QString& err);

protected:
    void run() override;

private:
    QString iface_;
    QString bpf_;
    std::atomic<bool> stop_{false};
};

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

private slots:
    void onOpenPcap();
    void onStartLive();
    void onStopLive();
    void onPacketReceived(const packetlens::DecodedPacket& pkt);
    void onRowSelected();
    void onShowStreams();

private:
    QComboBox* ifaceBox_ = nullptr;
    QLineEdit* bpfEdit_ = nullptr;
    QTableWidget* table_ = nullptr;
    QTreeWidget* protoTree_ = nullptr;
    QPlainTextEdit* hexView_ = nullptr;

    std::vector<packetlens::DecodedPacket> packets_;
    packetlens::StreamReassembler reassembler_;
    CaptureWorker* worker_ = nullptr;
};
