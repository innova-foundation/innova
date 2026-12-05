#include "nyxv2dialog.h"

#include "base58.h"
#include "emojipicker.h"
#include "guiutil.h"
#include "init.h"
#include "innovarpc.h"
#include "ipfsattach.h"
#include "nyxidentity.h"
#include "nyxsafety.h"
#include "nyxui.h"
#include <ipfs/http/transport-curl.h>
#include "json/json_spirit_writer_template.h"

#include <QAbstractTextDocumentLayout>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFutureWatcher>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPainter>
#include <QPainterPath>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProgressDialog>
#include <QPushButton>
#include <QRegularExpression>
#include <QScreen>
#include <QScrollBar>
#include <QSettings>
#include <QSplitter>
#include <QStyledItemDelegate>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextBrowser>
#include <QThread>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrent>
#include <atomic>
#include <functional>
#include <thread>

using namespace json_spirit;

namespace {

enum
{
    RoleKind = Qt::UserRole,
    RoleId,
    RoleName,
    RolePreview,
    RoleTime,
    RoleUnread,
    RoleLive,
    RoleNote,
    RoleSuite,
    RoleTip,
};

const Value& Get(const Value& v, const char* k)
{
    static const Value null;
    if (v.type() != obj_type)
        return null;
    const Object& o = v.get_obj();
    for (size_t i = 0; i < o.size(); ++i)
        if (o[i].name_ == k)
            return o[i].value_;
    return null;
}

QString Str(const Value& v, const char* k)
{
    const Value& x = Get(v, k);
    if (x.type() == str_type)
        return QString::fromStdString(NyxStripBidi(x.get_str()));
    if (x.type() == int_type)
        return QString::number((qlonglong)x.get_int64());
    return QString();
}

bool Bool(const Value& v, const char* k)
{
    const Value& x = Get(v, k);
    return x.type() == bool_type && x.get_bool();
}

qint64 Int(const Value& v, const char* k)
{
    const Value& x = Get(v, k);
    return x.type() == int_type ? (qint64)x.get_int64() : 0;
}

int Ask(QWidget* parent, QMessageBox::Icon icon, const QString& title, const QString& text,
        QMessageBox::StandardButtons buttons = QMessageBox::Ok, QMessageBox::StandardButton def = QMessageBox::NoButton)
{
    QMessageBox m(icon, title, text, buttons, parent);
    m.setTextFormat(Qt::PlainText);
    if (def != QMessageBox::NoButton)
        m.setDefaultButton(def);
    return m.exec();
}

QString Esc(const QString& s)
{
    return s.toHtmlEscaped();
}

// Tooltips auto-detect rich text; escape and force it.
QString Tip(const QString& s)
{
    return "<p style=\"white-space:pre-wrap;\">" + s.toHtmlEscaped() + "</p>";
}

bool IsDark(const QPalette& p)
{
    return p.color(QPalette::Window).lightness() < 128;
}

QString Hex(const QColor& c)
{
    return c.name(QColor::HexRgb);
}

QColor Muted(const QPalette& p)
{
    QColor t = p.color(QPalette::Text), b = p.color(QPalette::Base);
    return QColor((t.red() + b.red() * 2) / 3 + 10, (t.green() + b.green() * 2) / 3 + 10,
                  (t.blue() + b.blue() * 2) / 3 + 10);
}

QColor NameColour(const QString& key, bool fDark)
{
    return QColor::fromHsv(NyxAvatarHue(key.toStdString()), fDark ? 110 : 200, fDark ? 245 : 160);
}

QString HumanSize(qint64 n)
{
    if (n < 1024)
        return QObject::tr("%1 B").arg(n);
    if (n < 1024 * 1024)
        return QObject::tr("%1 KB").arg(n / 1024.0, 0, 'f', 1);
    if (n < 1024LL * 1024 * 1024)
        return QObject::tr("%1 MB").arg(n / 1048576.0, 0, 'f', 1);
    return QObject::tr("%1 GB").arg(n / 1073741824.0, 0, 'f', 2);
}

QString DayLabel(const QDate& d)
{
    const QDate today = QDate::currentDate();
    if (d == today)
        return QObject::tr("Today");
    if (d == today.addDays(-1))
        return QObject::tr("Yesterday");
    return QLocale().toString(d, QLocale::LongFormat);
}

QString ShortTime(qint64 t)
{
    const QDateTime dt = QDateTime::fromSecsSinceEpoch(t);
    if (dt.date() == QDate::currentDate())
        return QLocale().toString(dt.time(), QLocale::ShortFormat);
    if (dt.date().daysTo(QDate::currentDate()) < 7)
        return QLocale().dayName(dt.date().dayOfWeek(), QLocale::ShortFormat);
    return QLocale().toString(dt.date(), QLocale::ShortFormat);
}

enum Glyph { GPlus, GSmile, GSend, GFile, GGroup };

QIcon GlyphIcon(Glyph g, const QColor& c, int px, qreal dpr)
{
    QPixmap pm(QSize(px, px) * dpr);
    pm.setDevicePixelRatio(dpr);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    QPen pen(c, px / 11.0, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    p.setPen(pen);
    const qreal m = px * 0.18, s = px - 2 * m;
    switch (g)
    {
    case GPlus:
        p.drawLine(QPointF(px / 2.0, m), QPointF(px / 2.0, px - m));
        p.drawLine(QPointF(m, px / 2.0), QPointF(px - m, px / 2.0));
        break;
    case GSmile:
        p.drawEllipse(QRectF(m, m, s, s));
        p.setBrush(c);
        p.drawEllipse(QPointF(px * 0.39, px * 0.42), px / 22.0, px / 22.0);
        p.drawEllipse(QPointF(px * 0.61, px * 0.42), px / 22.0, px / 22.0);
        p.setBrush(Qt::NoBrush);
        p.drawArc(QRectF(px * 0.33, px * 0.38, px * 0.34, px * 0.3), 200 * 16, 140 * 16);
        break;
    case GSend:
    {
        QPainterPath path;
        path.moveTo(m, m + s * 0.05);
        path.lineTo(px - m, px / 2.0);
        path.lineTo(m, px - m - s * 0.05);
        path.lineTo(m + s * 0.18, px / 2.0);
        path.closeSubpath();
        p.setBrush(c);
        p.drawPath(path);
        break;
    }
    case GFile:
    {
        QPainterPath path;
        const qreal l = px * 0.22, r = px * 0.78, t = px * 0.1, b = px * 0.9, f = px * 0.2;
        path.moveTo(l, t);
        path.lineTo(r - f, t);
        path.lineTo(r, t + f);
        path.lineTo(r, b);
        path.lineTo(l, b);
        path.closeSubpath();
        p.drawPath(path);
        p.drawLine(QPointF(r - f, t), QPointF(r - f, t + f));
        p.drawLine(QPointF(r - f, t + f), QPointF(r, t + f));
        break;
    }
    case GGroup:
        p.drawEllipse(QRectF(px * 0.2, px * 0.18, px * 0.28, px * 0.28));
        p.drawEllipse(QRectF(px * 0.52, px * 0.18, px * 0.28, px * 0.28));
        p.drawArc(QRectF(px * 0.08, px * 0.52, px * 0.5, px * 0.5), 0, 180 * 16);
        p.drawArc(QRectF(px * 0.42, px * 0.52, px * 0.5, px * 0.5), 0, 180 * 16);
        break;
    }
    p.end();
    return QIcon(pm);
}

QWidget* Banner(const QString& colour, QLabel*& text, QPushButton* button = 0)
{
    QWidget* w = new QWidget();
    w->setObjectName("nyxBanner");
    w->setAttribute(Qt::WA_StyledBackground, true);
    w->setStyleSheet(QString("#nyxBanner { background-color: %1; border-radius: 8px; }"
                             "#nyxBanner QLabel { color: white; background: transparent; }"
                             "#nyxBanner QPushButton { color: white; background: rgba(255,255,255,40);"
                             " border: 1px solid rgba(255,255,255,90); border-radius: 6px; padding: 5px 12px; }"
                             "#nyxBanner QPushButton:hover { background: rgba(255,255,255,70); }").arg(colour));
    QHBoxLayout* l = new QHBoxLayout(w);
    l->setContentsMargins(12, 10, 12, 10);
    text = new QLabel();
    text->setWordWrap(true);
    text->setTextInteractionFlags(Qt::TextSelectableByMouse);
    l->addWidget(text, 1);
    if (button)
        l->addWidget(button);
    w->hide();
    return w;
}

QMap<QString, QString> Nicknames()
{
    QMap<QString, QString> m;
    QSettings s;
    const int n = s.beginReadArray("chatNicknames");
    for (int i = 0; i < n; ++i)
    {
        s.setArrayIndex(i);
        m[s.value("address").toString()] = s.value("name").toString();
    }
    s.endArray();
    return m;
}

QString PeerName(const QMap<QString, QString>& nicks, const QString& addr)
{
    return QString::fromStdString(NyxDisplayName(addr.toStdString(), nicks.value(addr).toStdString(), ""));
}

/** Conversation rail row: avatar, name, preview, time, unread badge. */
class ThreadDelegate : public QStyledItemDelegate
{
public:
    explicit ThreadDelegate(QObject* parent) : QStyledItemDelegate(parent) {}

    QSize sizeHint(const QStyleOptionViewItem&, const QModelIndex&) const override { return QSize(220, 58); }

    void paint(QPainter* p, const QStyleOptionViewItem& opt, const QModelIndex& idx) const override
    {
        p->save();
        p->setRenderHint(QPainter::Antialiasing);
        const QPalette& pal = opt.palette;
        const bool fDark = IsDark(pal);
        const QRectF r = QRectF(opt.rect).adjusted(6, 2, -6, -2);
        const bool fSel = opt.state & QStyle::State_Selected, fHover = opt.state & QStyle::State_MouseOver;
        if (fSel || fHover)
        {
            QColor bg = pal.color(QPalette::Text);
            bg.setAlpha(fSel ? (fDark ? 38 : 26) : (fDark ? 18 : 12));
            p->setPen(Qt::NoPen);
            p->setBrush(bg);
            p->drawRoundedRect(r, 8, 8);
        }
        const bool fGroup = idx.data(RoleKind).toString() == "group";
        const QString id = idx.data(RoleId).toString(), name = idx.data(RoleName).toString();
        const qreal dpr = p->device() ? p->device()->devicePixelRatioF() : 1.0;
        const int av = 38;
        const QPointF ap(r.left() + 8, r.center().y() - av / 2.0);
        p->drawPixmap(ap, NyxV2Dialog::Avatar(id, name, av, dpr, fGroup));
        if (!fGroup && idx.data(RoleLive).toBool())
        {
            const QPointF c(ap.x() + av - 5, ap.y() + av - 5);
            p->setPen(QPen(pal.color(QPalette::Base), 3));
            p->setBrush(QColor("#23a55a"));
            p->drawEllipse(c, 5.5, 5.5);
        }
        const int unread = idx.data(RoleUnread).toInt();
        const qreal x = ap.x() + av + 10, right = r.right() - 10;
        QFont fn = opt.font;
        fn.setBold(true);
        fn.setPointSizeF(fn.pointSizeF() * 1.02);
        QFont fs = opt.font;
        fs.setPointSizeF(fs.pointSizeF() * 0.88);
        const QString when = idx.data(RoleTime).toLongLong() ? ShortTime(idx.data(RoleTime).toLongLong()) : QString();
        p->setFont(fs);
        const qreal ww = when.isEmpty() ? 0 : QFontMetricsF(fs).horizontalAdvance(when) + 6;
        p->setPen(Muted(pal));
        p->drawText(QRectF(right - ww, r.top() + 9, ww, 18), Qt::AlignRight | Qt::AlignVCenter, when);
        p->setFont(fn);
        p->setPen(pal.color(QPalette::Text));
        QString title = name;
        if (!idx.data(RoleNote).toString().isEmpty())
            title += "  " + idx.data(RoleNote).toString();
        p->drawText(QRectF(x, r.top() + 9, right - ww - x, 18), Qt::AlignLeft | Qt::AlignVCenter,
                    QFontMetricsF(fn).elidedText(title, Qt::ElideRight, right - ww - x));
        QString prev = idx.data(RolePreview).toString();
        qreal bw = 0;
        if (unread > 0)
        {
            const QString n = unread > 99 ? "99+" : QString::number(unread);
            QFont fb = fs;
            fb.setBold(true);
            p->setFont(fb);
            bw = qMax<qreal>(20, QFontMetricsF(fb).horizontalAdvance(n) + 12);
            const QRectF br(right - bw, r.top() + 31, bw, 18);
            p->setPen(Qt::NoPen);
            p->setBrush(QColor("#e5484d"));
            p->drawRoundedRect(br, 9, 9);
            p->setPen(Qt::white);
            p->drawText(br, Qt::AlignCenter, n);
            bw += 6;
        }
        QFont fp = fs;
        fp.setBold(unread > 0);
        p->setFont(fp);
        p->setPen(unread > 0 ? pal.color(QPalette::Text) : Muted(pal));
        p->drawText(QRectF(x, r.top() + 31, right - bw - x, 18), Qt::AlignLeft | Qt::AlignVCenter,
                    QFontMetricsF(fp).elidedText(prev, Qt::ElideRight, right - bw - x));
        p->restore();
    }
};

} // namespace

QPixmap NyxV2Dialog::Avatar(const QString& key, const QString& label, int px, qreal dpr, bool fGroup)
{
    static QHash<QString, QPixmap> cache;
    const QString ck = QString("%1|%2|%3|%4|%5").arg(key, label).arg(px).arg(dpr).arg(fGroup);
    auto it = cache.constFind(ck);
    if (it != cache.constEnd())
        return it.value();
    QPixmap pm(QSize(px, px) * dpr);
    pm.setDevicePixelRatio(dpr);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(Qt::NoPen);
    const int hue = NyxAvatarHue(key.toStdString());
    QLinearGradient g(0, 0, px, px);
    g.setColorAt(0, QColor::fromHsv(hue, 150, 215));
    g.setColorAt(1, QColor::fromHsv((hue + 28) % 360, 175, 170));
    p.setBrush(g);
    if (fGroup)
        p.drawRoundedRect(QRectF(0, 0, px, px), px * 0.3, px * 0.3);
    else
        p.drawEllipse(QRectF(0, 0, px, px));
    QFont f = QApplication::font();
    f.setPixelSize(qMax(8, px * 2 / 5));
    f.setBold(true);
    p.setFont(f);
    p.setPen(Qt::white);
    QString ini = QString::fromStdString(NyxInitials(label.toStdString(), key.toStdString()));
    if (fGroup && !label.isEmpty())
        ini = label.left(1).toUpper();
    p.drawText(QRectF(0, 0, px, px), Qt::AlignCenter, ini);
    p.end();
    if (cache.size() > 512)
        cache.clear();
    cache.insert(ck, pm);
    return pm;
}

void NyxV2Dialog::KeepOnScreen(QWidget* w)
{
    QScreen* s = QGuiApplication::screenAt(w->frameGeometry().center());
    if (!s)
        s = w->screen() ? w->screen() : QGuiApplication::primaryScreen();
    if (!s)
        return;
    const QRect a = s->availableGeometry();
    QRect g = w->frameGeometry();
    if (g.width() > a.width() || g.height() > a.height())
    {
        w->resize(qMin(w->width(), a.width() - (g.width() - w->width())),
                  qMin(w->height(), a.height() - (g.height() - w->height())));
        g = w->frameGeometry();
    }
    QPoint tl = g.topLeft();
    tl.setX(qBound(a.left(), tl.x(), a.right() - g.width() + 1));
    tl.setY(qBound(a.top(), tl.y(), a.bottom() - g.height() + 1));
    if (tl != g.topLeft())
        w->move(tl);
}

bool NyxV2Dialog::Call(const QStringList& params, Value& out, QString& err)
{
    Array a;
    for (int i = 0; i < params.size(); ++i)
        a.push_back(params[i].toStdString());
    try
    {
        out = tableRPC.execute("nyx", a);
        return true;
    }
    catch (Object& e)
    {
        err = Str(Value(e), "message");
        if (err.isEmpty())
            err = tr("the node refused the call");
    }
    catch (std::exception& e)
    {
        err = QString::fromStdString(e.what());
    }
    catch (...)
    {
        err = tr("the node refused the call");
    }
    return false;
}

NyxV2Dialog::NyxV2Dialog(QWidget *parent)
    : QDialog(parent), nBusy(0), emojiPicker(0), fThreadsBusy(false), fViewBusy(false)
{
    setWindowTitle(tr("Nyx secure messenger"));
    setObjectName("nyxV2");
    setMinimumSize(720, 480);
    const QPalette pal = palette();
    const bool fDark = IsDark(pal);
    const QString muted = Hex(Muted(pal));
    const QString rail = Hex(fDark ? pal.color(QPalette::Window).darker(115) : pal.color(QPalette::Window).darker(103));
    const QString field = Hex(fDark ? pal.color(QPalette::Base).lighter(130) : pal.color(QPalette::Window).darker(104));
    setStyleSheet(QString(
        "#nyxRail { background: %1; border-right: 1px solid rgba(127,127,127,40); }"
        "#nyxRail QListWidget { background: transparent; border: none; outline: none; }"
        "#nyxRailTitle { font-size: 15px; font-weight: 700; }"
        "#nyxSearch { background: %2; border: none; border-radius: 6px; padding: 6px 10px; }"
        "#nyxHeader { border-bottom: 1px solid rgba(127,127,127,40); }"
        "#nyxHeaderTitle { font-size: 15px; font-weight: 700; }"
        "#nyxHeaderSub, #nyxMuted { color: %3; }"
        "#nyxThread { border: none; background: palette(base); }"
        "#nyxComposer { background: %2; border-radius: 10px; }"
        "#nyxComposer QPlainTextEdit { background: transparent; border: none; }"
        "#nyxComposer QToolButton { border: none; border-radius: 6px; padding: 4px; }"
        "#nyxComposer QToolButton:hover { background: rgba(127,127,127,45); }"
        "#nyxJump { background: #5865f2; color: white; border: none; border-radius: 14px; padding: 6px 14px;"
        " font-weight: 600; }"
        "#nyxJump:hover { background: #4752c4; }"
        "#nyxEmpty { color: %3; font-size: 14px; }"
        "#nyxStatus { color: %3; }"
        "QToolButton#nyxRailBtn { border: none; border-radius: 6px; padding: 4px; }"
        "QToolButton#nyxRailBtn:hover { background: rgba(127,127,127,45); }")
                      .arg(rail, field, muted));

    QVBoxLayout* root = new QVBoxLayout(this);
    root->setContentsMargins(10, 10, 10, 8);
    root->setSpacing(8);

    QHBoxLayout* top = new QHBoxLayout();
    QLabel* ml = new QLabel(tr("My address"));
    ml->setObjectName("nyxMuted");
    top->addWidget(ml);
    addrEdit = new QLineEdit();
    addrEdit->setPlaceholderText(tr("Wallet address that owns this identity"));
    addrEdit->setText(QSettings().value("nyxv2/address").toString());
    addrEdit->setClearButtonEnabled(true);
    top->addWidget(addrEdit, 1);
    modeBox = new QComboBox();
    modeBox->addItem(tr("Post-quantum keys"), "pq");
    modeBox->addItem(tr("Classical keys"), "classical");
    modeBox->setItemData(0, tr("ML-KEM-768 + ML-DSA-65. Recommended."), Qt::ToolTipRole);
    modeBox->setItemData(1, tr("X25519 + Ed25519"), Qt::ToolTipRole);
    modeBox->setToolTip(tr("Applies to new identities and new devices. Post-quantum is recommended."));
    top->addWidget(modeBox);
    QPushButton* load = new QPushButton(tr("Load"));
    load->setDefault(false);
    load->setAutoDefault(false);
    top->addWidget(load);
    busyLabel = new QLabel(tr("Working..."));
    busyLabel->setObjectName("nyxMuted");
    busyLabel->setVisible(false);
    top->addWidget(busyLabel);
    root->addLayout(top);

    tabs = new QTabWidget();
    tabs->setDocumentMode(true);
    root->addWidget(tabs, 1);

    // Chats
    {
        QWidget* page = new QWidget();
        QHBoxLayout* l = new QHBoxLayout(page);
        l->setContentsMargins(0, 0, 0, 0);
        QSplitter* split = new QSplitter();
        split->setChildrenCollapsible(false);
        split->setHandleWidth(1);

        QWidget* left = new QWidget();
        left->setObjectName("nyxRail");
        left->setAttribute(Qt::WA_StyledBackground, true);
        left->setMinimumWidth(220);
        QVBoxLayout* ll = new QVBoxLayout(left);
        ll->setContentsMargins(6, 10, 6, 6);
        ll->setSpacing(6);
        QHBoxLayout* lh = new QHBoxLayout();
        lh->setContentsMargins(8, 0, 2, 0);
        QLabel* rt = new QLabel(tr("Messages"));
        rt->setObjectName("nyxRailTitle");
        lh->addWidget(rt, 1);
        const qreal dpr = devicePixelRatioF();
        const QColor ic = pal.color(QPalette::Text);
        QToolButton* newGroup = new QToolButton();
        newGroup->setObjectName("nyxRailBtn");
        newGroup->setIcon(GlyphIcon(GGroup, ic, 20, dpr));
        newGroup->setIconSize(QSize(20, 20));
        newGroup->setToolTip(tr("New group"));
        QToolButton* newDirect = new QToolButton();
        newDirect->setObjectName("nyxRailBtn");
        newDirect->setIcon(GlyphIcon(GPlus, ic, 20, dpr));
        newDirect->setIconSize(QSize(20, 20));
        newDirect->setToolTip(tr("New direct message"));
        lh->addWidget(newGroup);
        lh->addWidget(newDirect);
        ll->addLayout(lh);
        QLineEdit* search = new QLineEdit();
        search->setObjectName("nyxSearch");
        search->setPlaceholderText(tr("Find a conversation"));
        ll->addWidget(search);
        threadList = new QListWidget();
        threadList->setItemDelegate(new ThreadDelegate(threadList));
        threadList->setMouseTracking(true);
        threadList->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
        threadList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        threadList->setUniformItemSizes(true);
        ll->addWidget(threadList, 1);
        split->addWidget(left);

        QWidget* right = new QWidget();
        QVBoxLayout* rl = new QVBoxLayout(right);
        rl->setContentsMargins(0, 0, 0, 0);
        rl->setSpacing(0);
        QWidget* header = new QWidget();
        header->setObjectName("nyxHeader");
        header->setAttribute(Qt::WA_StyledBackground, true);
        QHBoxLayout* hl = new QHBoxLayout(header);
        hl->setContentsMargins(14, 8, 10, 8);
        headerAvatar = new QLabel();
        headerAvatar->setFixedSize(34, 34);
        hl->addWidget(headerAvatar);
        QVBoxLayout* ht = new QVBoxLayout();
        ht->setSpacing(0);
        headerTitle = new QLabel();
        headerTitle->setObjectName("nyxHeaderTitle");
        headerTitle->setTextFormat(Qt::PlainText);
        headerTitle->setTextInteractionFlags(Qt::TextSelectableByMouse);
        headerSub = new QLabel();
        headerSub->setObjectName("nyxHeaderSub");
        headerSub->setTextFormat(Qt::PlainText);
        ht->addWidget(headerTitle);
        ht->addWidget(headerSub);
        hl->addLayout(ht, 1);
        groupBar = new QWidget();
        QHBoxLayout* g = new QHBoxLayout(groupBar);
        g->setContentsMargins(0, 0, 0, 0);
        QPushButton* add = new QPushButton(tr("Add member"));
        QPushButton* rem = new QPushButton(tr("Remove member"));
        QPushButton* leave = new QPushButton(tr("Leave"));
        for (QPushButton* b : {add, rem, leave})
        {
            b->setAutoDefault(false);
            g->addWidget(b);
        }
        groupBar->hide();
        hl->addWidget(groupBar);
        rl->addWidget(header);

        threadView = new QTextBrowser();
        threadView->setObjectName("nyxThread");
        threadView->setOpenLinks(false);
        threadView->setFrameShape(QFrame::NoFrame);
        threadView->document()->setDocumentMargin(14);
        threadView->verticalScrollBar()->setSingleStep(24);
        rl->addWidget(threadView, 1);
        emptyState = new QLabel(threadView->viewport());
        emptyState->setObjectName("nyxEmpty");
        emptyState->setAlignment(Qt::AlignCenter);
        emptyState->setWordWrap(true);
        jumpButton = new QPushButton(tr("New messages  ↓"), threadView);
        jumpButton->setObjectName("nyxJump");
        jumpButton->setCursor(Qt::PointingHandCursor);
        jumpButton->setAutoDefault(false);
        jumpButton->hide();
        threadView->installEventFilter(this);

        QWidget* cw = new QWidget();
        QVBoxLayout* cwl = new QVBoxLayout(cw);
        cwl->setContentsMargins(14, 6, 14, 10);
        QWidget* comp = new QWidget();
        comp->setObjectName("nyxComposer");
        comp->setAttribute(Qt::WA_StyledBackground, true);
        QHBoxLayout* c = new QHBoxLayout(comp);
        c->setContentsMargins(8, 4, 8, 4);
        c->setSpacing(4);
        attachButton = new QToolButton();
        attachButton->setIcon(GlyphIcon(GPlus, Muted(pal).darker(fDark ? 70 : 130), 22, dpr));
        attachButton->setIconSize(QSize(22, 22));
        attachButton->setToolTip(tr("Attach a file. It is encrypted, stored on IPFS, and its key is sent in this chat."));
        composer = new QPlainTextEdit();
        composer->setPlaceholderText(tr("Message"));
        composer->setTabChangesFocus(true);
        composer->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        composer->installEventFilter(this);
        emojiButton = new QToolButton();
        emojiButton->setIcon(GlyphIcon(GSmile, Muted(pal).darker(fDark ? 70 : 130), 22, dpr));
        emojiButton->setIconSize(QSize(22, 22));
        emojiButton->setToolTip(tr("Emoji"));
        sendButton = new QToolButton();
        sendButton->setIcon(GlyphIcon(GSend, QColor("#5865f2"), 22, dpr));
        sendButton->setIconSize(QSize(22, 22));
        sendButton->setToolTip(tr("Send (Enter). Shift+Enter adds a new line."));
        c->addWidget(attachButton, 0, Qt::AlignBottom);
        c->addWidget(composer, 1);
        c->addWidget(emojiButton, 0, Qt::AlignBottom);
        c->addWidget(sendButton, 0, Qt::AlignBottom);
        cwl->addWidget(comp);
        rl->addWidget(cw);
        split->addWidget(right);
        split->setStretchFactor(0, 0);
        split->setStretchFactor(1, 1);
        split->setSizes(QList<int>() << 270 << 700);
        l->addWidget(split);
        tabs->addTab(page, tr("Chats"));

        connect(threadList, SIGNAL(itemSelectionChanged()), this, SLOT(onThreadSelected()));
        connect(sendButton, SIGNAL(clicked()), this, SLOT(onSend()));
        connect(attachButton, SIGNAL(clicked()), this, SLOT(onAttach()));
        connect(threadView, &QTextBrowser::anchorClicked, this, [this](const QUrl& u) {
            if (u.scheme() == "nyxfile")
                onDownload(u.path(), QUrl::fromPercentEncoding(u.fragment().toUtf8()));
        });
        connect(threadView->verticalScrollBar(), &QScrollBar::valueChanged, this, [this]() {
            if (atBottom())
                jumpButton->hide();
        });
        connect(jumpButton, &QPushButton::clicked, this, [this]() {
            threadView->verticalScrollBar()->setValue(threadView->verticalScrollBar()->maximum());
            jumpButton->hide();
        });
        connect(composer->document()->documentLayout(), &QAbstractTextDocumentLayout::documentSizeChanged, this,
                [this]() { adjustComposer(); });
        connect(newGroup, SIGNAL(clicked()), this, SLOT(onGroupCreate()));
        connect(newDirect, SIGNAL(clicked()), this, SLOT(onNewChat()));
        connect(search, &QLineEdit::textChanged, this, [this](const QString& q) {
            for (int i = 0; i < threadList->count(); ++i)
            {
                QListWidgetItem* it = threadList->item(i);
                it->setHidden(!q.isEmpty() && !it->data(RoleName).toString().contains(q, Qt::CaseInsensitive)
                              && !it->data(RoleId).toString().contains(q, Qt::CaseInsensitive));
            }
        });
        connect(add, &QPushButton::clicked, this, [this]() { onGroupMember("groupadd"); });
        connect(rem, &QPushButton::clicked, this, [this]() { onGroupMember("groupremove"); });
        connect(leave, &QPushButton::clicked, this, [this]() { onGroupMember("groupleave"); });
        connect(emojiButton, &QToolButton::clicked, this, [this]() {
            if (!emojiPicker)
            {
                emojiPicker = new EmojiPicker(this);
                connect(emojiPicker, &EmojiPicker::emojiSelected, this, [this](const QString& e) {
                    composer->insertPlainText(e);
                    composer->setFocus();
                });
            }
            emojiPicker->move(emojiButton->mapToGlobal(
                QPoint(emojiButton->width() - emojiPicker->width(), -emojiPicker->height() - 8)));
            emojiPicker->show();
            KeepOnScreen(emojiPicker);
        });
    }

    // Identity and devices
    {
        QWidget* page = new QWidget();
        QVBoxLayout* l = new QVBoxLayout(page);
        l->setContentsMargins(14, 12, 14, 12);
        QPushButton* confirm = new QPushButton(tr("This device is the real one"));
        alarmBanner = Banner("#b3261e", alarmText, confirm);
        l->addWidget(alarmBanner);
        idStatus = new QLabel();
        idStatus->setWordWrap(true);
        idStatus->setTextFormat(Qt::PlainText);
        l->addWidget(idStatus);
        ownSafety = new QLabel();
        ownSafety->setTextFormat(Qt::PlainText);
        ownSafety->setWordWrap(true);
        ownSafety->setTextInteractionFlags(Qt::TextSelectableByMouse);
        ownSafety->setFont(GUIUtil::bitcoinAddressFont());
        l->addWidget(ownSafety);
        deviceTable = new QTableWidget(0, 5);
        deviceTable->setHorizontalHeaderLabels(QStringList() << tr("Device") << tr("This node") << tr("Usable")
                                                             << tr("Expires") << tr("Cert hash"));
        deviceTable->horizontalHeader()->setStretchLastSection(true);
        deviceTable->verticalHeader()->hide();
        deviceTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        deviceTable->setSelectionMode(QAbstractItemView::SingleSelection);
        deviceTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        deviceTable->setAlternatingRowColors(true);
        l->addWidget(deviceTable, 1);
        QHBoxLayout* b = new QHBoxLayout();
        QPushButton* init = new QPushButton(tr("Create identity"));
        QPushButton* reset = new QPushButton(tr("Reset identity..."));
        QPushButton* revoke = new QPushButton(tr("Revoke selected device..."));
        b->addWidget(init);
        b->addWidget(reset);
        b->addStretch();
        b->addWidget(revoke);
        l->addLayout(b);
        QLabel* ph = new QLabel(tr("Add a device: pair on the new node, approve the request on an existing "
                                   "device, then install the returned cert on the new node."));
        ph->setWordWrap(true);
        ph->setObjectName("nyxMuted");
        l->addWidget(ph);
        pairText = new QPlainTextEdit();
        pairText->setPlaceholderText(tr("Pairing request or approved cert (hex)"));
        pairText->setMaximumHeight(80);
        pairText->setFont(GUIUtil::bitcoinAddressFont());
        l->addWidget(pairText);
        QHBoxLayout* p = new QHBoxLayout();
        QPushButton* pair = new QPushButton(tr("1. Pair this node"));
        QPushButton* approve = new QPushButton(tr("2. Approve request..."));
        QPushButton* install = new QPushButton(tr("3. Install cert"));
        p->addWidget(pair);
        p->addWidget(approve);
        p->addWidget(install);
        p->addStretch();
        l->addLayout(p);
        for (QPushButton* x : {confirm, init, reset, revoke, pair, approve, install})
            x->setAutoDefault(false);
        tabs->addTab(page, tr("Identity and devices"));
        connect(init, SIGNAL(clicked()), this, SLOT(onInit()));
        connect(reset, SIGNAL(clicked()), this, SLOT(onReset()));
        connect(confirm, SIGNAL(clicked()), this, SLOT(onConfirm()));
        connect(revoke, SIGNAL(clicked()), this, SLOT(onRevoke()));
        connect(pair, SIGNAL(clicked()), this, SLOT(onPair()));
        connect(approve, SIGNAL(clicked()), this, SLOT(onApprove()));
        connect(install, SIGNAL(clicked()), this, SLOT(onInstall()));
    }

    // Contact verification
    {
        QWidget* page = new QWidget();
        QVBoxLayout* l = new QVBoxLayout(page);
        l->setContentsMargins(14, 12, 14, 12);
        QHBoxLayout* h = new QHBoxLayout();
        contactEdit = new QLineEdit();
        contactEdit->setPlaceholderText(tr("Contact address"));
        QPushButton* verify = new QPushButton(tr("Fetch and verify"));
        verify->setAutoDefault(false);
        h->addWidget(contactEdit, 1);
        h->addWidget(verify);
        connect(contactEdit, SIGNAL(textChanged(QString)), this, SLOT(clearContact()));
        connect(contactEdit, SIGNAL(returnPressed()), this, SLOT(onVerifyContact()));
        l->addLayout(h);
        QLabel* frozenText;
        frozenBanner = Banner("#b3261e", frozenText);
        frozenText->setText(tr("<b>Address frozen.</b> Two different keyrings were published for this address at "
                               "the same sequence. Nothing is sent to it until its owner confirms on exactly one "
                               "device."));
        l->addWidget(frozenBanner);
        QPushButton* accept = new QPushButton(tr("Accept new identity..."));
        accept->setAutoDefault(false);
        resetBanner = Banner("#a15c00", resetText, accept);
        l->addWidget(resetBanner);
        downgradeBox = new QCheckBox(tr("Allow the reset to replace post-quantum keys with classical ones"));
        downgradeBox->hide();
        l->addWidget(downgradeBox);
        contactStatus = new QLabel();
        contactStatus->setWordWrap(true);
        contactStatus->setTextFormat(Qt::PlainText);
        l->addWidget(contactStatus);
        contactSafety = new QLabel();
        contactSafety->setTextFormat(Qt::PlainText);
        contactSafety->setWordWrap(true);
        contactSafety->setTextInteractionFlags(Qt::TextSelectableByMouse);
        contactSafety->setFont(GUIUtil::bitcoinAddressFont());
        l->addWidget(contactSafety);
        QLabel* hint = new QLabel(tr("Compare the safety number with your contact over another channel. It "
                                     "changes when their devices change."));
        hint->setWordWrap(true);
        hint->setObjectName("nyxMuted");
        l->addWidget(hint);
        l->addStretch();
        tabs->addTab(page, tr("Contacts"));
        connect(verify, SIGNAL(clicked()), this, SLOT(onVerifyContact()));
        connect(accept, SIGNAL(clicked()), this, SLOT(onAcceptReset()));
    }

    resultView = new QLabel();
    resultView->setObjectName("nyxStatus");
    resultView->setWordWrap(true);
    resultView->setTextFormat(Qt::PlainText);
    resultView->setTextInteractionFlags(Qt::TextSelectableByMouse);
    root->addWidget(resultView);

    pollTimer = new QTimer(this);
    pollTimer->setInterval(4000);
    connect(pollTimer, &QTimer::timeout, this, [this]() {
        if (isVisible() && !self().isEmpty())
            refreshThreads();
    });

    connect(load, SIGNAL(clicked()), this, SLOT(refreshIdentity()));
    connect(addrEdit, SIGNAL(returnPressed()), this, SLOT(refreshIdentity()));
    updateHeader();
    adjustComposer();
    if (!addrEdit->text().isEmpty())
        refreshIdentity();
    pollTimer->start();
}

void NyxV2Dialog::showEvent(QShowEvent* e)
{
    QDialog::showEvent(e);
    static const char* PLACED = "nyxPlaced";
    if (property(PLACED).toBool())
        return;
    setProperty(PLACED, true);
    QScreen* s = parentWidget() ? parentWidget()->screen() : screen();
    if (s)
    {
        const QRect a = s->availableGeometry();
        resize(qMin(1040, a.width() * 9 / 10), qMin(720, a.height() * 9 / 10));
        const QPoint c = parentWidget() ? parentWidget()->window()->frameGeometry().center() : a.center();
        move(c - QPoint(width() / 2, height() / 2));
    }
    KeepOnScreen(this);
}

bool NyxV2Dialog::eventFilter(QObject* o, QEvent* e)
{
    if (o == composer && e->type() == QEvent::KeyPress)
    {
        QKeyEvent* k = static_cast<QKeyEvent*>(e);
        if ((k->key() == Qt::Key_Return || k->key() == Qt::Key_Enter) && !(k->modifiers() & Qt::ShiftModifier))
        {
            onSend();
            return true;
        }
    }
    if (o == threadView && e->type() == QEvent::Resize)
    {
        const QSize vs = threadView->viewport()->size();
        emptyState->setGeometry(20, 0, qMax(0, vs.width() - 40), vs.height());
        jumpButton->adjustSize();
        jumpButton->move((threadView->width() - jumpButton->width()) / 2,
                         threadView->height() - jumpButton->height() - 12);
    }
    return QDialog::eventFilter(o, e);
}

QString NyxV2Dialog::self() const
{
    return addrEdit->text().trimmed();
}

QString NyxV2Dialog::mode() const
{
    return modeBox->currentData().toString();
}

void NyxV2Dialog::setBusy(int delta)
{
    nBusy = qMax(0, nBusy + delta);
    busyLabel->setVisible(nBusy > 0);
}

void NyxV2Dialog::callAsync(const QList<QStringList>& calls,
                            const std::function<void(const QVector<NyxCallResult>&)>& done)
{
    setBusy(1);
    QFutureWatcher<QVector<NyxCallResult>>* w = new QFutureWatcher<QVector<NyxCallResult>>(this);
    connect(w, &QFutureWatcherBase::finished, this, [this, w, done]() {
        setBusy(-1);
        const QVector<NyxCallResult> r = w->result();
        w->deleteLater();
        done(r);
    });
    w->setFuture(QtConcurrent::run([calls]() {
        QVector<NyxCallResult> r;
        for (const QStringList& c : calls)
        {
            NyxCallResult x;
            x.fOk = Call(c, x.v, x.err);
            r.push_back(x);
        }
        return r;
    }));
}

void NyxV2Dialog::act(const QStringList& params, const std::function<void(const Value&)>& done)
{
    callAsync(QList<QStringList>() << params, [this, done](const QVector<NyxCallResult>& r) {
        if (r[0].fOk)
            done(r[0].v);
        else
            showError(r[0].err);
    });
}

void NyxV2Dialog::showError(const QString& err)
{
    resultView->setText(tr("Error: %1").arg(err));
}

void NyxV2Dialog::showResult(const Value& v)
{
    QString s = Str(v, "result");
    if (s.isEmpty())
        s = tr("Done.");
    resultView->setText(s);
    resultView->setToolTip(Tip(QString::fromStdString(write_string(v, true)).left(4000)));
}

void NyxV2Dialog::refreshIdentity()
{
    if (self().isEmpty())
    {
        updateHeader();
        return;
    }
    QSettings().setValue("nyxv2/address", self());
    const QString me = self();
    callAsync(QList<QStringList>() << (QStringList() << "keyring" << "show" << me) << (QStringList() << "devices" << me),
              [this, me](const QVector<NyxCallResult>& r) {
        if (me != self())
            return;
        alarmBanner->hide();
        deviceTable->setRowCount(0);
        ownSafety->clear();
        if (!r[0].fOk)
        {
            idStatus->setText(tr("No Nyx v2 identity on this node for this address. Create one, or pair this node "
                                 "with an existing device."));
            showError(r[0].err);
            refreshThreads();
            return;
        }
        const Value& v = r[0].v;
        const Value& kr = Get(v, "keyring");
        QString s = tr("Device %1 (%2), %3.").arg(Str(v, "device"), Str(v, "device_mode"),
                                                  Bool(v, "paired") ? tr("paired") : tr("not yet paired"));
        if (kr.type() == obj_type)
            s += " " + tr("Keyring epoch %1, sequence %2, %3 keys.").arg(Str(kr, "epoch"), Str(kr, "seq"),
                                                                        Str(kr, "mode"));
        idStatus->setText(s);
        if (kr.type() == obj_type)
            ownSafety->setText(tr("Your safety number: %1").arg(Str(kr, "safety_number")));
        const Value& tip = Get(v, "network_tip");
        if (Bool(v, "clone_alarm") || Bool(tip, "conflict"))
        {
            alarmText->setText(Bool(v, "clone_alarm")
                                   ? tr("<b>Another node is sending with this device's keys.</b> %1 If this node is "
                                        "the real one, confirm it; it gets fresh keys.").arg(Esc(Str(v, "alarm_reason")))
                                   : tr("<b>Keyring conflict.</b> Two keyrings exist for your address at the same "
                                        "sequence and contacts have frozen it. Confirm on exactly one device."));
            alarmBanner->show();
        }
        if (r[1].fOk && r[1].v.type() == array_type)
        {
            const Array& a = r[1].v.get_array();
            deviceTable->setRowCount(a.size());
            for (size_t i = 0; i < a.size(); ++i)
            {
                qint64 exp = Int(a[i], "expiry");
                QStringList cols;
                cols << Str(a[i], "device") << (Bool(a[i], "this_node") ? tr("yes") : QString())
                     << (Bool(a[i], "usable") ? tr("yes") : tr("no"))
                     << (exp ? QLocale().toString(QDateTime::fromSecsSinceEpoch(exp), QLocale::ShortFormat) : QString())
                     << Str(a[i], "cert_hash");
                for (int c = 0; c < cols.size(); ++c)
                    deviceTable->setItem(i, c, new QTableWidgetItem(cols[c]));
            }
            deviceTable->resizeColumnsToContents();
        }
        refreshThreads();
    });
}

void NyxV2Dialog::onInit()
{
    if (self().isEmpty())
    {
        showError(tr("enter your address first"));
        return;
    }
    act(QStringList() << "keyring" << "init" << self() << mode(), [this](const Value& v) {
        showResult(v);
        refreshIdentity();
    });
}

void NyxV2Dialog::onReset()
{
    if (Ask(this, QMessageBox::Warning, tr("Reset identity"),
                             tr("This replaces every device of %1 with a new one on this node. Every contact "
                                "sees an identity reset warning and must accept it before you can talk again. "
                                "Other devices stop working.\n\nOnly do this if you lost your devices.").arg(self()),
                             QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    act(QStringList() << "keyring" << "reset" << self() << mode(), [this](const Value& v) {
        showResult(v);
        refreshIdentity();
    });
}

void NyxV2Dialog::onConfirm()
{
    if (Ask(this, QMessageBox::Question, tr("Confirm this device"),
                              tr("Confirm on one device only. The others lose this identity."),
                              QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    act(QStringList() << "keyring" << "confirm" << self(), [this](const Value& v) {
        showResult(v);
        refreshIdentity();
    });
}

void NyxV2Dialog::onPair()
{
    act(QStringList() << "device" << "pair" << self() << mode(), [this](const Value& v) {
        pairText->setPlainText(Str(v, "request"));
        resultView->setText(tr("Pairing code %1. Check that the approving device shows the same code. "
                               "Copy the request above to it.").arg(Str(v, "pairing_code")));
    });
}

void NyxV2Dialog::onApprove()
{
    const QString req = pairText->toPlainText().trimmed();
    if (req.isEmpty())
    {
        showError(tr("paste the pairing request first"));
        return;
    }
    act(QStringList() << "device" << "code" << req, [this, req](const Value& v) {
        bool fOk = false;
        const QString typed = QInputDialog::getText(
            this, tr("Approve device"),
            tr("This request has pairing code:\n%1\n\nType the code shown on the new device. Approve only if they "
               "match.").arg(Str(v, "pairing_code")),
            QLineEdit::Normal, QString(), &fOk).trimmed();
        if (!fOk || typed.isEmpty())
            return;
        act(QStringList() << "device" << "approve" << self() << req << typed, [this](const Value& a) {
            pairText->setPlainText(Str(a, "cert"));
            resultView->setText(tr("Approved. Copy the cert above to the new node and install it there."));
            refreshIdentity();
        });
    });
}

void NyxV2Dialog::onInstall()
{
    const QString cert = pairText->toPlainText().trimmed();
    if (cert.isEmpty())
    {
        showError(tr("paste the approved cert first"));
        return;
    }
    act(QStringList() << "device" << "install" << self() << cert, [this](const Value& v) {
        showResult(v);
        pairText->clear();
        refreshIdentity();
    });
}

void NyxV2Dialog::onRevoke()
{
    QList<QTableWidgetItem*> sel = deviceTable->selectedItems();
    if (sel.isEmpty())
    {
        showError(tr("select a device first"));
        return;
    }
    const QString dev = deviceTable->item(sel.first()->row(), 0)->text();
    if (Ask(this, QMessageBox::Warning, tr("Revoke device"), tr("Remove device %1 from this identity?").arg(dev),
                             QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    act(QStringList() << "device" << "revoke" << self() << dev, [this](const Value& v) {
        showResult(v);
        refreshIdentity();
    });
}

void NyxV2Dialog::clearContact()
{
    frozenBanner->hide();
    resetBanner->hide();
    downgradeBox->hide();
    downgradeBox->setChecked(false);
    contactStatus->clear();
    contactSafety->clear();
    resetText->clear();
    shownContact.clear();
    shownResetHash.clear();
    resultView->clear();
}

void NyxV2Dialog::onVerifyContact()
{
    const QString c = contactEdit->text().trimmed();
    clearContact();
    if (c.isEmpty())
        return;
    contactStatus->setText(tr("Fetching..."));
    callAsync(QList<QStringList>() << (QStringList() << "keyring" << "contact" << c),
              [this, c](const QVector<NyxCallResult>& r) {
        if (c != contactEdit->text().trimmed())
            return;
        if (!r[0].fOk)
        {
            contactStatus->setText(tr("No verified keyring found for this address."));
            showError(r[0].err);
            return;
        }
        const Value& v = r[0].v;
        QString s = Bool(v, "can_send") ? tr("Verified. Messages to this contact are end-to-end encrypted.")
                                        : tr("Sending to this contact is blocked.");
        const Value& kr = Get(v, "keyring");
        if (kr.type() == obj_type)
            s += " " + tr("Epoch %1, %2 keys.").arg(Str(kr, "epoch"), Str(kr, "mode"));
        contactStatus->setText(s);
        if (!Str(v, "safety_number").isEmpty())
            contactSafety->setText(tr("Safety number: %1").arg(Str(v, "safety_number")));
        if (Bool(v, "frozen"))
            frozenBanner->show();
        if (Bool(v, "reset_pending"))
        {
            const Value& rs = Get(v, "reset");
            const bool fDown = Str(kr, "mode") == "pq" && Str(rs, "mode") == "classical";
            resetText->setText(tr("<b>Identity reset.</b> Every device of this address was replaced. This is what a "
                                  "stolen wallet key looks like. Compare the new safety number with the owner "
                                  "before accepting.<br>New safety number: <tt>%1</tt>%2")
                                   .arg(Esc(Str(rs, "new_safety_number")),
                                        fDown ? tr("<br><b>The new keys are classical, not post-quantum.</b>") : QString()));
            downgradeBox->setVisible(fDown);
            downgradeBox->setChecked(false);
            shownContact = c;
            shownResetHash = Str(rs, "keyring_hash");
            resetBanner->setVisible(!shownResetHash.isEmpty());
        }
    });
}

void NyxV2Dialog::onAcceptReset()
{
    if (shownContact.isEmpty() || shownResetHash.isEmpty() || shownContact != contactEdit->text().trimmed())
    {
        showError(tr("fetch and verify the contact again before accepting"));
        return;
    }
    if (Ask(this, QMessageBox::Warning, tr("Accept new identity"),
                             tr("Accept the new keys for %1? Do this only after comparing the new safety number "
                                "with its owner.").arg(shownContact),
                             QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    QStringList p;
    p << "keyring" << "accept" << shownContact << shownResetHash;
    if (downgradeBox->isVisible() && downgradeBox->isChecked())
        p << "downgrade";
    callAsync(QList<QStringList>() << p, [this](const QVector<NyxCallResult>& r) {
        onVerifyContact();
        if (!r[0].fOk)
            showError(r[0].err);
    });
}

void NyxV2Dialog::onNewChat()
{
    if (self().isEmpty())
    {
        showError(tr("enter your address first"));
        return;
    }
    QDialog dlg(this);
    dlg.setWindowTitle(tr("New direct message"));
    dlg.setMinimumWidth(440);
    QVBoxLayout* v = new QVBoxLayout(&dlg);
    QFormLayout* form = new QFormLayout();
    QLineEdit* a = new QLineEdit();
    a->setPlaceholderText(tr("Innova address"));
    form->addRow(tr("Contact"), a);
    v->addLayout(form);
    QLabel* hint = new QLabel(tr("The contact needs a published Nyx v2 identity. The first message sets up a "
                                 "post-quantum session."));
    hint->setWordWrap(true);
    hint->setObjectName("nyxMuted");
    v->addWidget(hint);
    QLabel* err = new QLabel();
    err->setStyleSheet("color: #e5484d;");
    err->hide();
    v->addWidget(err);
    QDialogButtonBox* bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    bb->button(QDialogButtonBox::Ok)->setText(tr("Open chat"));
    v->addWidget(bb);
    connect(bb, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(bb, &QDialogButtonBox::accepted, &dlg, [&]() {
        const QString s = a->text().trimmed();
        if (!CBitcoinAddress(s.toStdString()).IsValid())
            err->setText(tr("That is not a valid Innova address."));
        else if (s == self())
            err->setText(tr("That is your own address."));
        else
        {
            dlg.accept();
            return;
        }
        err->show();
    });
    a->setFocus();
    if (dlg.exec() != QDialog::Accepted)
        return;
    const QString peer = a->text().trimmed();
    for (int i = 0; i < threadList->count(); ++i)
        if (threadList->item(i)->data(RoleId).toString() == peer)
        {
            threadList->setCurrentRow(i);
            return;
        }
    QListWidgetItem* it = new QListWidgetItem();
    it->setData(RoleKind, "peer");
    it->setData(RoleId, peer);
    it->setData(RoleName, PeerName(Nicknames(), peer));
    it->setData(RolePreview, tr("New conversation"));
    threadList->insertItem(0, it);
    threadList->setCurrentItem(it);
    composer->setFocus();
}

void NyxV2Dialog::refreshThreads()
{
    if (self().isEmpty() || fThreadsBusy)
        return;
    fThreadsBusy = true;
    const QString me = self();
    callAsync(QList<QStringList>() << (QStringList() << "session" << "list" << me)
                                   << (QStringList() << "session" << "messages" << me)
                                   << (QStringList() << "session" << "grouplist" << me),
              [this, me](const QVector<NyxCallResult>& r) {
        fThreadsBusy = false;
        if (me != self())
            return;
        struct Row { QString name, preview, note, suite; qint64 t = 0; int in = 0; bool live = false; };
        QMap<QString, Row> peers;
        QStringList order;
        const QMap<QString, QString> nicks = Nicknames();
        if (r[0].fOk && r[0].v.type() == array_type)
            for (const Value& s : r[0].v.get_array())
            {
                const QString p = Str(s, "peer");
                if (!peers.contains(p))
                    order << p;
                peers[p].live = true;
                if (peers[p].suite.isEmpty())
                    peers[p].suite = Str(s, "suite");
            }
        if (r[1].fOk && r[1].v.type() == array_type)
            for (const Value& m : r[1].v.get_array())
            {
                const QString p = Str(m, "peer");
                if (!peers.contains(p))
                    order << p;
                Row& row = peers[p];
                const qint64 t = Int(m, "time");
                if (Str(m, "direction") != "out")
                    row.in++;
                if (t >= row.t)
                {
                    row.t = t;
                    const Value& a = Get(m, "attachment");
                    const QString body = a.type() == obj_type ? tr("File: %1").arg(Str(a, "name"))
                                                              : Str(m, "text").simplified();
                    row.preview = (Str(m, "direction") == "out" ? tr("You: ") : QString()) + body;
                }
            }
        struct Item { QString kind, id, name, preview, note, suite; qint64 t; int unread; bool live; QString tip; };
        QVector<Item> items;
        QSettings st;
        for (const QString& p : order)
        {
            const Row& row = peers[p];
            const QString key = "nyxv2/seen/" + me + "/" + p;
            mapIncoming[p] = row.in;
            int unread = row.in - st.value(key, -1).toInt();
            if (st.value(key, -1).toInt() < 0)
            {
                st.setValue(key, row.in);
                unread = 0;
            }
            items.push_back({"peer", p, PeerName(nicks, p),
                             row.preview.isEmpty() ? (row.live ? tr("Session ready") : QString()) : row.preview,
                             QString(), row.suite, row.t, qMax(0, unread), row.live, p});
        }
        if (r[2].fOk && r[2].v.type() == array_type)
            for (const Value& g : r[2].v.get_array())
            {
                QStringList members;
                const Value& a = Get(g, "members");
                if (a.type() == array_type)
                    for (const Value& m : a.get_array())
                        members << (m.type() == str_type ? QString::fromStdString(m.get_str()) : Str(m, "address"));
                const QString note = Bool(g, "frozen") ? tr("(frozen)") : (!Bool(g, "member") ? tr("(left)") : QString());
                items.push_back({"group", Str(g, "gid"), Str(g, "name"), tr("%n member(s)", "", members.size()),
                                 note, QString(), 0, 0, false,
                                 tr("Owner %1\nMembers: %2").arg(Str(g, "owner"), members.join(", "))});
            }
        std::stable_sort(items.begin(), items.end(), [](const Item& a, const Item& b) { return a.t > b.t; });

        // Keep the selected row and any just-opened chat that has no messages yet.
        const QString cur = threadList->currentItem() ? threadList->currentItem()->data(RoleId).toString() : QString();
        QVector<QListWidgetItem*> pending;
        for (int i = 0; i < threadList->count(); ++i)
        {
            QListWidgetItem* it = threadList->item(i);
            bool fFound = false;
            for (const Item& x : items)
                fFound |= x.id == it->data(RoleId).toString();
            if (!fFound && it->data(RoleKind).toString() == "peer")
                pending.push_back(it->clone());
        }
        threadList->blockSignals(true);
        threadList->clear();
        for (QListWidgetItem* it : pending)
            threadList->addItem(it);
        for (const Item& x : items)
        {
            QListWidgetItem* it = new QListWidgetItem(threadList);
            it->setData(RoleKind, x.kind);
            it->setData(RoleId, x.id);
            it->setData(RoleName, x.name);
            it->setData(RolePreview, x.preview);
            it->setData(RoleNote, x.note);
            it->setData(RoleSuite, x.suite);
            it->setData(RoleTime, x.t);
            it->setData(RoleUnread, x.id == cur && isActiveWindow() ? 0 : x.unread);
            it->setData(RoleLive, x.live);
            it->setToolTip(Tip(x.tip));
            it->setData(RoleTip, x.tip);
        }
        bool fSel = false;
        for (int i = 0; i < threadList->count(); ++i)
            if (threadList->item(i)->data(RoleId).toString() == cur)
            {
                threadList->setCurrentRow(i);
                fSel = true;
            }
        threadList->blockSignals(false);
        if (fSel)
            onThreadSelected();
        else if (!cur.isEmpty() || shownThreadKey.isEmpty())
        {
            shownThreadKey.clear();
            updateHeader();
        }
    });
}

void NyxV2Dialog::updateHeader()
{
    QListWidgetItem* it = threadList->currentItem();
    const qreal dpr = devicePixelRatioF();
    const bool fChat = it && !self().isEmpty();
    composer->setEnabled(fChat);
    attachButton->setEnabled(fChat && it->data(RoleKind).toString() != "group");
    emojiButton->setEnabled(fChat);
    sendButton->setEnabled(fChat);
    if (!fChat)
    {
        headerAvatar->clear();
        headerTitle->setText(self().isEmpty() ? tr("Nyx secure messenger") : tr("No conversation selected"));
        headerSub->setText(tr("End-to-end encrypted, post-quantum by default"));
        groupBar->hide();
        threadView->clear();
        shownThreadSig.clear();
        emptyState->setText(self().isEmpty()
                                ? tr("Enter the wallet address that owns your Nyx identity above, then press Load.")
                                : tr("Pick a conversation on the left, or start one with +."));
        emptyState->show();
        return;
    }
    emptyState->hide();
    const bool fGroup = it->data(RoleKind).toString() == "group";
    const QString id = it->data(RoleId).toString(), name = it->data(RoleName).toString();
    headerAvatar->setPixmap(Avatar(id, name, 34, dpr, fGroup));
    headerTitle->setText(name + (it->data(RoleNote).toString().isEmpty() ? QString() : "  " + it->data(RoleNote).toString()));
    groupBar->setVisible(fGroup);
    if (fGroup)
        headerSub->setText(it->data(RoleTip).toString().section('\n', 1));
    else
    {
        const QString suite = it->data(RoleSuite).toString();
        headerSub->setText(id + "  ·  " + (suite.isEmpty() ? tr("No session yet") : suite));
    }
    headerTitle->setToolTip(Tip(id));
    composer->setPlaceholderText(tr("Message %1").arg(fGroup ? "#" + name : name));
}

bool NyxV2Dialog::atBottom() const
{
    const QScrollBar* sb = threadView->verticalScrollBar();
    return sb->value() >= sb->maximum() - 8;
}

void NyxV2Dialog::onThreadSelected()
{
    QListWidgetItem* it = threadList->currentItem();
    updateHeader();
    if (!it || self().isEmpty())
        return;
    const bool fGroup = it->data(RoleKind).toString() == "group";
    const QString id = it->data(RoleId).toString();
    const QString key = (fGroup ? "g:" : "p:") + id;
    if (key != shownThreadKey)
    {
        shownThreadKey = key;
        shownThreadSig.clear();
        threadView->clear();
        jumpButton->hide();
    }
    if (!fGroup)
    {
        QSettings().setValue("nyxv2/seen/" + self() + "/" + id, mapIncoming.value(id));
        it->setData(RoleUnread, 0);
    }
    if (fViewBusy)
        return;
    fViewBusy = true;
    QStringList p;
    p << "session" << (fGroup ? "groupmessages" : "messages") << self() << id;
    callAsync(QList<QStringList>() << p, [this, key, fGroup, id](const QVector<NyxCallResult>& r) {
        fViewBusy = false;
        if (key != shownThreadKey)
        {
            onThreadSelected();
            return;
        }
        if (!r[0].fOk || r[0].v.type() != array_type)
        {
            if (!r[0].fOk && !r[0].err.isEmpty())
                showError(r[0].err);
            return;
        }
        renderThread(r[0].v, fGroup, id);
    });
}

void NyxV2Dialog::renderThread(const Value& msgs, bool fGroup, const QString& id)
{
    const std::string sig = write_string(msgs, false);
    const QString qsig = QString::number(qHash(QByteArray::fromStdString(sig))) + ":" + QString::number(sig.size());
    if (qsig == shownThreadSig)
        return;
    const bool fFirst = shownThreadSig.isEmpty();
    shownThreadSig = qsig;
    const bool fWasBottom = atBottom();
    const int oldPos = threadView->verticalScrollBar()->value();

    const QPalette pal = palette();
    const bool fDark = IsDark(pal);
    const QString muted = Hex(Muted(pal)), text = Hex(pal.color(QPalette::Text));
    const QString card = Hex(fDark ? pal.color(QPalette::Base).lighter(135) : pal.color(QPalette::Window).darker(103));
    const QString line = Hex(fDark ? pal.color(QPalette::Base).lighter(160) : pal.color(QPalette::Window).darker(112));
    const QString link = fDark ? "#8ea1ff" : "#3b4cca";
    const qreal dpr = qMax<qreal>(2.0, devicePixelRatioF());
    const QMap<QString, QString> nicks = Nicknames();
    QTextDocument* doc = threadView->document();
    doc->setDefaultStyleSheet(QString("a { color: %1; text-decoration: none; font-weight: 600; }").arg(link));
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
    const QPixmap filePm = GlyphIcon(GFile, QColor(link), 32, dpr).pixmap(QSize(32, 32), dpr);
#else
    const QPixmap filePm = GlyphIcon(GFile, QColor(link), 32, dpr).pixmap(QSize(32, 32) * dpr);
#endif
    doc->addResource(QTextDocument::ImageResource, QUrl("nyxicon:file"), filePm.toImage());

    QString html;
    QString lastSender;
    qint64 lastTime = 0;
    int lastDay = -1;
    int n = 0;
    for (const Value& m : msgs.get_array())
    {
        ++n;
        const bool fOut = Str(m, "direction") == "out";
        const QString sender = fOut ? self() : (fGroup ? Str(m, "sender") : (Str(m, "peer").isEmpty() ? id : Str(m, "peer")));
        const QString who = fOut ? tr("You") : PeerName(nicks, sender);
        const QString kind = Str(m, "kind");
        const qint64 t = Int(m, "time");
        const QDateTime dt = QDateTime::fromSecsSinceEpoch(t);
        const int day = (int)dt.date().toJulianDay();
        if (day != lastDay)
        {
            html += QString("<table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"margin-top:14px; "
                            "margin-bottom:6px;\"><tr><td width=\"45%\"><hr style=\"background-color:%1;\" /></td>"
                            "<td align=\"center\" style=\"color:%2; font-size:small; font-weight:600; "
                            "padding-left:8px; padding-right:8px;\" nowrap>%3</td><td width=\"45%\">"
                            "<hr style=\"background-color:%1;\" /></td></tr></table>")
                        .arg(line, muted, Esc(DayLabel(dt.date())));
            lastSender.clear();
        }
        if (fGroup && !kind.isEmpty() && kind != "msg")
        {
            html += QString("<p style=\"margin-left:52px; color:%1; font-style:italic;\">%2 %3 · %4</p>")
                        .arg(muted, Esc(who), Esc(kind), Esc(QLocale().toString(dt.time(), QLocale::ShortFormat)));
            lastSender.clear();
            lastDay = day;
            continue;
        }
        const bool fGrouped = NyxGroupsWith(lastSender.toStdString(), lastTime, lastDay, sender.toStdString(), t, day);
        lastSender = sender;
        lastTime = t;
        lastDay = day;

        QString body;
        const Value& a = Get(m, "attachment");
        if (a.type() == obj_type)
        {
            const QString fname = Str(a, "name");
            body = QString("<table cellspacing=\"0\" cellpadding=\"10\" border=\"1\" style=\"border-color:%1; "
                           "border-style:solid; background-color:%2; margin-top:4px;\"><tr>"
                           "<td valign=\"middle\"><img src=\"nyxicon:file\" width=\"32\" height=\"32\" /></td>"
                           "<td valign=\"middle\" style=\"padding-right:24px;\"><span style=\"font-weight:600;\">%3</span>"
                           "<br /><span style=\"color:%4; font-size:small;\">%5 · %6</span></td>"
                           "<td valign=\"middle\"><a href=\"nyxfile:%7#%8\">%9</a></td></tr></table>")
                       .arg(line, card, Esc(fname), muted, Esc(HumanSize(Int(a, "size"))),
                            tr("encrypted on IPFS"), Esc(Str(m, "logical_id")),
                            Esc(QString::fromLatin1(QUrl::toPercentEncoding(fname))), tr("Download"));
        }
        else
            body = Esc(Str(m, "text")).replace("\n", "<br />");
        const QString mode = Str(m, "mode") == "pq" ? tr("PQ") : (Str(m, "mode").isEmpty() ? QString() : tr("classical"));
        if (!fGrouped)
        {
            const QString av = "nyxav:" + QString::number(qHash(sender));
            doc->addResource(QTextDocument::ImageResource, QUrl(av),
                             Avatar(sender, who == tr("You") ? QString() : who, 40, dpr).toImage());
            html += QString("<table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"margin-top:10px;\">"
                            "<tr><td width=\"52\" valign=\"top\"><img src=\"%1\" width=\"40\" height=\"40\" /></td>"
                            "<td valign=\"top\"><span style=\"font-weight:700; color:%2;\">%3</span>"
                            "&nbsp;&nbsp;<span style=\"color:%4; font-size:small;\">%5%6</span>"
                            "<div style=\"color:%7; margin-top:2px;\">%8</div></td></tr></table>")
                        .arg(av, Hex(fOut ? pal.color(QPalette::Text) : NameColour(sender, fDark)), Esc(who), muted,
                             Esc(QLocale().toString(dt, QLocale::ShortFormat)),
                             mode.isEmpty() ? QString() : " · " + Esc(mode), text, body);
        }
        else
            html += QString("<table width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"margin-top:2px;\">"
                            "<tr><td width=\"52\" valign=\"top\" style=\"color:%1; font-size:x-small; "
                            "padding-top:2px;\">%2</td><td valign=\"top\" style=\"color:%3;\">%4</td></tr></table>")
                        .arg(Hex(pal.color(QPalette::Base)), Esc(QLocale().toString(dt.time(), QLocale::ShortFormat)),
                             text, body);
    }
    if (n == 0)
    {
        emptyState->setText(tr("This is the start of your encrypted conversation.\nSay hello."));
        emptyState->show();
    }
    else
        emptyState->hide();
    threadView->setHtml(html);
    QScrollBar* sb = threadView->verticalScrollBar();
    if (fFirst || fWasBottom)
    {
        sb->setValue(sb->maximum());
        jumpButton->hide();
    }
    else
    {
        sb->setValue(oldPos);
        jumpButton->adjustSize();
        jumpButton->move((threadView->width() - jumpButton->width()) / 2,
                         threadView->height() - jumpButton->height() - 12);
        jumpButton->show();
        jumpButton->raise();
    }
}

void NyxV2Dialog::adjustComposer()
{
    const QFontMetrics fm(composer->font());
    const int lines = qBound(1, (int)composer->document()->size().height(), 8);
    const int h = lines * fm.lineSpacing() + 2 * (int)composer->document()->documentMargin() + 6;
    composer->setFixedHeight(qMax(fm.lineSpacing() + 18, h));
}

void NyxV2Dialog::onSend()
{
    QListWidgetItem* it = threadList->currentItem();
    const QString text = composer->toPlainText();
    if (!it || text.trimmed().isEmpty() || !sendButton->isEnabled())
        return;
    if (NyxDetectSecret(text.toStdString()) != NYX_SECRET_NONE)
    {
        Ask(this, QMessageBox::Critical, tr("Do not send this"), tr(NYX_SECRET_WARNING));
        return;
    }
    const bool fGroup = it->data(RoleKind).toString() == "group";
    const QString id = it->data(RoleId).toString();
    sendButton->setEnabled(false);
    composer->setReadOnly(true);
    callAsync(QList<QStringList>() << (QStringList() << "session" << (fGroup ? "groupsend" : "send") << self() << id << text),
              [this](const QVector<NyxCallResult>& r) {
        composer->setReadOnly(false);
        updateHeader();
        if (!r[0].fOk)
        {
            showError(r[0].err);
            return;
        }
        composer->clear();
        composer->setFocus();
        showResult(r[0].v);
        onThreadSelected();
        refreshThreads();
    });
}

bool NyxV2Dialog::transfer(const QString& label,
                           const std::function<bool(ipfs::http::TransferControl*, Object&, std::string&)>& job,
                           Object& out, QString& err)
{
    ipfs::http::TransferControl ctrl;
    std::atomic<bool> fDone(false);
    bool fOk = false;
    std::string sError;
    pollTimer->stop();
    std::thread t([&]() {
        try
        {
            fOk = job(&ctrl, out, sError);
        }
        catch (const std::exception& e)
        {
            sError = e.what();
        }
        fDone = true;
    });
    QProgressDialog dlg(label, tr("Cancel"), 0, 1000, this);
    QLabel* dlgLabel = new QLabel(label);
    dlgLabel->setTextFormat(Qt::PlainText);
    dlg.setLabel(dlgLabel);
    dlg.setWindowTitle(tr("Nyx attachment"));
    dlg.setWindowModality(Qt::WindowModal);
    dlg.setMinimumDuration(0);
    dlg.setMinimumWidth(380);
    dlg.setAutoClose(false);
    dlg.setAutoReset(false);
    while (!fDone)
    {
        if ((dlg.wasCanceled() || ShutdownRequested() || fShutdown) && !ctrl.cancel)
        {
            ctrl.cancel = true;
            dlg.setLabelText(tr("Cancelling..."));
        }
        const uint64_t total = ctrl.total, done = ctrl.done;
        dlg.setValue(total ? (int)(done * 1000 / total) : 0);
        if (total)
            dlg.setLabelText(QString("%1\n%2 / %3").arg(label, HumanSize(done), HumanSize(total)));
        QApplication::processEvents(QEventLoop::AllEvents, 100);
        QThread::msleep(30);
    }
    t.join();
    dlg.close();
    pollTimer->start();
    err = QString::fromStdString(sError);
    if (!fOk && err.isEmpty())
        err = tr("The transfer failed.");
    if (!fOk && err.contains("IPFS", Qt::CaseInsensitive) == false && (err.contains("connect", Qt::CaseInsensitive)
                                                                      || err.contains("refused", Qt::CaseInsensitive)))
        err += "\n\n" + tr("Attachments need a reachable IPFS node. Start a local IPFS daemon (API on "
                           "127.0.0.1:5001) or set -ipfsip, then try again.");
    return fOk;
}

void NyxV2Dialog::onAttach()
{
    QListWidgetItem* it = threadList->currentItem();
    if (!it || it->data(RoleKind).toString() == "group")
    {
        Ask(this, QMessageBox::Information, tr("Attach file"), tr("Select a direct chat first. Group attachments are not supported yet."));
        return;
    }
    const QString path = QFileDialog::getOpenFileName(this, tr("Attach file"));
    if (path.isEmpty())
        return;
    const std::string from = self().toStdString(), to = it->data(RoleId).toString().toStdString(),
                      file = path.toStdString();
    Object o;
    QString err;
    if (!transfer(tr("Encrypting and uploading %1...").arg(QFileInfo(path).fileName()),
                  [&](ipfs::http::TransferControl* c, Object& out, std::string& e) {
                      return NyxFileSend(from, to, file, "", c, out, e);
                  },
                  o, err))
    {
        Ask(this, QMessageBox::Warning, tr("Attach file"), err);
        return;
    }
    showResult(Value(o));
    onThreadSelected();
}

void NyxV2Dialog::onDownload(const QString& logicalId, const QString& name)
{
    const QString dir = QFileDialog::getExistingDirectory(this, tr("Save %1 to").arg(name.isEmpty() ? tr("attachment") : name));
    if (dir.isEmpty())
        return;
    const std::string addr = self().toStdString(), id = logicalId.toStdString(), dest = dir.toStdString();
    Object o;
    QString err;
    if (!transfer(tr("Downloading and verifying %1...").arg(name),
                  [&](ipfs::http::TransferControl* c, Object& out, std::string& e) {
                      return NyxFileFetch(addr, id, dest, c, out, e);
                  },
                  o, err))
    {
        Ask(this, QMessageBox::Warning, tr("Download"), err);
        return;
    }
    const Value& p = find_value(o, "path");
    const QString saved = p.type() == str_type ? QString::fromStdString(p.get_str()) : dir;
    QMessageBox box(QMessageBox::Information, tr("Download"), tr("Saved and verified:\n%1").arg(saved),
                    QMessageBox::Ok, this);
    box.setTextFormat(Qt::PlainText);
    QPushButton* show = box.addButton(tr("Show in folder"), QMessageBox::ActionRole);
    box.exec();
    if (box.clickedButton() == show)
        QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(saved).isDir() ? saved : QFileInfo(saved).absolutePath()));
}

void NyxV2Dialog::onGroupCreate()
{
    if (self().isEmpty())
    {
        showError(tr("enter your address first"));
        return;
    }
    QDialog dlg(this);
    dlg.setWindowTitle(tr("New group"));
    dlg.setMinimumWidth(460);
    QVBoxLayout* v = new QVBoxLayout(&dlg);
    QFormLayout* form = new QFormLayout();
    QLineEdit* name = new QLineEdit();
    name->setMaxLength(48);
    name->setPlaceholderText(tr("Group name"));
    QPlainTextEdit* members = new QPlainTextEdit();
    members->setPlaceholderText(tr("One address per line, up to 9"));
    members->setFixedHeight(120);
    form->addRow(tr("Name"), name);
    form->addRow(tr("Members"), members);
    v->addLayout(form);
    QLabel* err = new QLabel();
    err->setStyleSheet("color: #e5484d;");
    err->setWordWrap(true);
    err->hide();
    v->addWidget(err);
    QDialogButtonBox* bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    bb->button(QDialogButtonBox::Ok)->setText(tr("Create group"));
    v->addWidget(bb);
    QStringList list;
    connect(bb, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(bb, &QDialogButtonBox::accepted, &dlg, [&]() {
        list = members->toPlainText().split(QRegularExpression("[\\s,]+"), Qt::SkipEmptyParts);
        list.removeDuplicates();
        QStringList bad;
        for (const QString& m : list)
            if (!CBitcoinAddress(m.toStdString()).IsValid())
                bad << m;
        if (name->text().trimmed().isEmpty())
            err->setText(tr("Give the group a name."));
        else if (list.isEmpty())
            err->setText(tr("Add at least one member."));
        else if (list.size() > 9)
            err->setText(tr("A group has at most 9 other members."));
        else if (!bad.isEmpty())
            err->setText(tr("Not a valid address: %1").arg(bad.join(", ")));
        else
        {
            dlg.accept();
            return;
        }
        err->show();
    });
    name->setFocus();
    if (dlg.exec() != QDialog::Accepted)
        return;
    act(QStringList() << "session" << "groupcreate" << self() << name->text().trimmed() << list, [this](const Value& v) {
        showResult(v);
        refreshThreads();
    });
}

void NyxV2Dialog::onGroupMember(const QString& op)
{
    QListWidgetItem* it = threadList->currentItem();
    if (!it || it->data(RoleKind).toString() != "group")
        return;
    QStringList p;
    p << "session" << op << self() << it->data(RoleId).toString();
    if (op != "groupleave")
    {
        bool ok = false;
        const QString a = QInputDialog::getText(this, op == "groupadd" ? tr("Add member") : tr("Remove member"),
                                                tr("Member address:"), QLineEdit::Normal, QString(), &ok).trimmed();
        if (!ok || a.isEmpty())
            return;
        if (!CBitcoinAddress(a.toStdString()).IsValid())
        {
            showError(tr("not a valid Innova address"));
            return;
        }
        p << a;
    }
    else if (Ask(this, QMessageBox::Question, tr("Leave group"), tr("Leave this group?"),
                                   QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
        return;
    act(p, [this](const Value& v) {
        showResult(v);
        refreshThreads();
    });
}
