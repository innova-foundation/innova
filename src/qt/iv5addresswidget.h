#ifndef IV5ADDRESSWIDGET_H
#define IV5ADDRESSWIDGET_H

#include <QWidget>

class QLabel;
class QListWidget;
class QPushButton;
class WalletModel;

/** IV5 receiving addresses created this session (z_getnewiv5address). */
class Iv5AddressWidget : public QWidget
{
    Q_OBJECT

public:
    explicit Iv5AddressWidget(QWidget *parent = 0);
    void setModel(WalletModel *model);

private slots:
    void onNewAddressClicked();
    void onCopyAddressClicked();

private:
    WalletModel *model;
    QListWidget *addressList;
    QPushButton *newAddressButton;
    QLabel *statusLabel;
};

#endif // IV5ADDRESSWIDGET_H
