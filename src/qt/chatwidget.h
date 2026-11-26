#ifndef CHATWIDGET_H
#define CHATWIDGET_H

#include <QWidget>
#include <QListWidget>
#include <QListView>
#include <QTextEdit>
#include <QPushButton>
#include <QToolButton>
#include <QLabel>
#include <QSplitter>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QSortFilterProxyModel>
#include <QProgressBar>
#include <QTimer>
#include <QMap>
#include <QSet>
#include <QSettings>
#include <QDate>
#include <QDateTime>
#include <QAction>
#include <QPixmap>
#include <QtConcurrent/QtConcurrent>
#include <QFutureWatcher>

class MessageModel;
class WalletModel;
class EmojiPicker;
class EmojiAutocomplete;
class LinkPreviewFetcher;
struct NyxEmbed;

/** Discord-like chat widget with contacts panel and conversation view */
class ChatWidget : public QWidget
{
    Q_OBJECT

public:
    explicit ChatWidget(QWidget *parent = 0);
    ~ChatWidget();
    void setModel(MessageModel *msgModel, WalletModel *walletModel);

    /** Re-read the live messaging state and enable or disable the composer.
     *  Called whenever the page is shown so the state is never a stale snapshot
     *  taken before smsgenable/smsgdisable ran. */
    void refreshMessagingEnabled();
    void applyMessagingState(bool fEnabled);

    /** Turn the messaging subsystem on or off now and remember the choice.
     *  -nosmsg on the command line always wins. Returns the resulting state. */
    static bool setMessagingEnabled(bool fEnable, QString *pError = 0);
    /** Saved preference; defaults to the live state when never set. */
    static bool messagingPreference();
    /** Sender-side link previews (Options > Messaging); default on. */
    static bool linkPreviewsEnabled();
    static void setLinkPreviewsEnabled(bool fEnable);
    /** Opt-in typing indicator (Options > Messaging); default off. */
    static bool typingIndicatorsEnabled();
    static void setTypingIndicatorsEnabled(bool fEnable);
    /** Apply the saved preference once at startup. */
    static void applyMessagingPreference();

    /** Check if a message is an encrypted file attachment.
     *  Format: [file:CID:encKeyHex:filename:sizeBytes] */
    static bool isFileMessage(const QString& text);
    static bool parseFileMessage(const QString& text, QString& cid, QString& encKeyHex,
                                 QString& filename, qint64& size);

public slots:
    void onNewMessage();
    void onTypingReceived(const QString& senderAddr);

private slots:
    void onContactSelected(int row);
    void onSendClicked();
    void onNewChatClicked();
    void onFileAttachClicked();
    void onFileDownloadClicked(const QString& cid, const QString& encKeyHex, const QString& filename);
    void onFileUploadFinished();
    void onTypingTimeout();
    void onSendTypingNotification();
    void onEnableMessagingClicked();
    void updateSendButton();
    void confirmOpenUrl(const QString& link);
    void onContactMenu(const QPoint& pos);
    void adjustComposerHeight();

protected:
    bool eventFilter(QObject *obj, QEvent *event);
    void changeEvent(QEvent *event);

private:
    MessageModel *msgModel;
    WalletModel *walletModel;

    // Left panel -- contacts
    QListWidget *contactList;
    QToolButton *newChatButton;

    // Right panel -- conversation
    QWidget *chatHeader;
    QLabel *chatHeaderAvatar;
    QLabel *chatHeaderName;
    QToolButton *chatHeaderAddr;
    QLabel *chatHeaderLock;
    QWidget *messagingDisabledBanner;  // Shown when the messaging subsystem is off
    QPushButton *enableMessagingButton;
    QLabel *contactsEmptyLabel;
    QWidget *ipfsNotice;
    QListWidget *chatView;
    QTextEdit *messageInput;
    QAction *sendAction;
    QToolButton *emojiButton;
    QToolButton *attachButton;
    EmojiPicker *emojiPicker;
    EmojiAutocomplete *emojiAutocomplete;

    void refreshContacts();
    void loadConversation(const QString& address);
    struct RowArgs
    {
        QString text;
        QDateTime when;
        bool isMine;
        bool fFailed;
        QString failReason;
        const NyxEmbed* embed;
        QString owner;       // sender address
        bool fRequest;
        int modelRow;        // -1 when not backed by a model row
        bool fFile;
        QString cid, encKeyHex, filename;
        qint64 fileSize;
        QString mid;
        bool fEdited, fTombstone, fCanControl, fCanEdit;
        bool fReply, fReplyFound;
        QString replyMid, replyName, replyText;
        QList<QPair<QString, QStringList> > reactions;
        RowArgs() : isMine(false), fFailed(false), embed(0), fRequest(false), modelRow(-1), fFile(false), fileSize(0),
                    fEdited(false), fTombstone(false), fCanControl(false), fCanEdit(false), fReply(false), fReplyFound(false) {}
    };
    void addMessageRow(const RowArgs& a);
    void addChatBubble(const QString& text, const QDateTime& when, bool isMine,
                       bool fFailed = false, const QString& failReason = QString(),
                       const NyxEmbed* embed = 0, const QString& owner = QString(),
                       bool fRequest = false, int modelRow = -1);
    QListWidgetItem* addListWidget(QListWidget *list, QWidget *w, bool fSelectable = false);
    void relayoutChat();
    QPixmap avatarFor(const QString& address, const QString& name, int px);
    void setHeaderContact(const QString& address);
    void clearHeaderContact();
    void renameContact(const QString& address);
    void deleteConversation(const QString& address);
    void deleteMessageRow(int modelRow);
    bool canSend() const;
    void updateAttachState();
    QString myDisplayName() const { return tr("You"); }
    QWidget* makeEmbedCard(const NyxEmbed& e, bool fRemovable, const QString& owner);
    void removeEmbed(const QString& id, const QString& owner);
    /** NyxSenderState for a conversation partner, from the caches below. */
    int contactState(const QString& address) const;
    void refreshSafetyCache();
    void addRequestBar(const QString& address);
    void acceptContact(const QString& address);
    void blockContact(const QString& address);
    void schedulePreview();
    void onPreviewFinished(const QString& url, bool ok, const QString& title, const QString& desc,
                           const QString& site, const QByteArray& thumb);
    void clearPreview(bool fDismiss);
    void addDateSeparator(const QDate& date);
    void addCenteredNote(const QString& text);
    void showEmptyConversation();
    QString displayNameFor(const QString& address) const;
    void markRead(const QString& address);
    QString pickSendFromAddress() const;
    void addFileBubble(const QString& cid, const QString& encKeyHex,
                       const QString& filename, qint64 size, const QDateTime& when, bool isMine,
                       const QString& owner = QString(), int modelRow = -1);

    /** Encrypt file with AES-256-GCM and upload to IPFS.
     *  For files > CHUNK_SIZE, uses chunked upload with manifest.
     *  Thread-safe: no QMessageBox calls. Returns true on success. Error in outError. */
    static bool encryptAndUploadFile(const QString& filePath, QString& outCID, QString& outKeyHex, QString& outError);

    /** Download from IPFS and decrypt file with AES-256-GCM key.
     *  Supports both single-blob and chunked manifest formats.
     *  Thread-safe: no widget use. Returns true on success, fills outData; error in outError. */
    static bool downloadAndDecryptFile(const QString& cid, const QString& encKeyHex, QByteArray& outData, QString& outError);

    /** Check IPFS gateway connectivity. Returns max file size in bytes (0 = unavailable). */
    static qint64 checkIPFSGateway();

    /** Encrypt a single chunk with AES-256-GCM. Returns ciphertext with prepended tag. */
    static QByteArray encryptChunk(const QByteArray& plainData, const unsigned char* key,
                                   const unsigned char* baseNonce, uint32_t chunkIndex);

    /** Decrypt a single chunk. */
    static QByteArray decryptChunk(const QByteArray& cipherBlob, const unsigned char* key,
                                   const unsigned char* baseNonce, uint32_t chunkIndex);

    /** Get adaptive chunk size based on file size.
     *  1MB for < 50MB, 4MB for 50-500MB, 16MB for 500MB-2GB, 50MB for > 2GB. */
    static int getChunkSize(qint64 fileSize) {
        if (fileSize >= Q_INT64_C(2147483648)) return 50 * 1024 * 1024; // 50MB for 2GB+
        if (fileSize >= 500 * 1024 * 1024) return 16 * 1024 * 1024;    // 16MB for 500MB+
        if (fileSize >= 50 * 1024 * 1024) return 4 * 1024 * 1024;      // 4MB for 50MB+
        return 1024 * 1024; // 1MB default
    }
    /** Get number of parallel upload workers based on file size. */
    static int getParallelUploads(qint64 fileSize) {
        if (fileSize >= Q_INT64_C(2147483648)) return 8; // 8 concurrent for 2GB+
        if (fileSize >= 500 * 1024 * 1024) return 6;     // 6 concurrent for 500MB+
        if (fileSize >= 50 * 1024 * 1024) return 4;      // 4 concurrent for 50MB+
        return 1; // sequential for small files
    }
    static const int CHUNK_SIZE = 1024 * 1024; // default for small files

    QString currentContact;

    // Async file upload state
    QString pendingUploadFilePath;
    qint64 pendingUploadFileSize;
    QFutureWatcher<QPair<QString, QString>> *uploadWatcher;

    // Typing indicator state
    QMap<QString, qint64> mapTypingContacts; // address -> timestamp of last typing signal
    QTimer *typingDisplayTimer;    // fires every 1s to clear stale typing indicators
    QTimer *typingSendTimer;       // rate-limit outbound typing notifications (max 1 per 3s)
    bool typingSendPending;
    qint64 cachedIPFSMaxSize;      // cached gateway check result (0 = unchecked/unavailable)
    int ipfsState;                 // -1 unchecked, 0 unreachable, 1 reachable
    bool fUploading;
    QMap<QString, QString> mapBookLabels;
    QString cachedOwnAddress;
    QMap<QString, QPixmap> mapAvatarCache;
    QString lastRowSender;         // grouping state of the last message row
    qint64 lastRowTime;
    qint64 lastRowDay;
    QMap<QString, qint64> mapLastReadTime; // address -> msec timestamp when conversation was last opened
    QMap<QString, QString> mapContactNicknames; // address -> user-assigned nickname

    // Link preview for the message being composed
    LinkPreviewFetcher *previewFetcher;
    QTimer *previewTimer;
    QWidget *previewChip;
    QLabel *previewChipText;
    QString previewUrl;           // URL of the ready preview
    QString previewDismissedUrl;  // user closed the preview for this URL
    QString previewTitle, previewDesc, previewSite;
    QByteArray previewThumb;
    QSet<QString> setSentTo;      // addresses this wallet has messaged
    QSet<QString> setAddressBook;
    QSet<QString> setHiddenNow;   // removals sent this session, before the outbox echo arrives

    // Replies, reactions, edit and delete-for-everyone
    QSet<QString> setDraftContacts;   // opened with + but nothing sent yet
    QString replyMid;
    QWidget *replyChip;
    QLabel *replyChipText;
    QString reactTargetMid;
    QMap<QString, bool> mapPendingReact;      // "mid\nemoji" -> wanted state, coalesced for 3 s
    QMap<QString, bool> mapBaseReactMine;     // "mid\nemoji" -> this wallet has reacted
    QTimer *reactTimer;
    QMap<QString, QListWidgetItem*> mapMidItems;
    QSet<QString> setMyAddrs;
    QWidget* makeReactionBar(const RowArgs& a);
    void startReply(const QString& mid, const QString& name, const QString& snippet);
    void cancelReply();
    void toggleReaction(const QString& mid, const QString& emoji);
    void flushReactions();
    void openReactPicker(const QString& mid, QWidget *anchor);
    void editMessage(const QString& mid, const QString& current);
    void unsendMessage(const QString& mid);
    void scrollToMid(const QString& mid);
    void openConversation(const QString& address);

    // Group chats (pairwise fan-out); list key is "group:<gid>"
    struct GroupInfo
    {
        QString gid, name, owner, myAddr;
        QStringList members;
        bool fMember, fRequest, fFrozen;
        qint64 lastTs;
        GroupInfo() : fMember(false), fRequest(false), fFrozen(false), lastTs(0) {}
    };
    QMap<QString, GroupInfo> mapGroups;
    QWidget *membersPanel;
    QLabel *membersTitle;
    QListWidget *membersList;
    QPushButton *membersAddButton;
    QPushButton *membersRenameButton;
    QPushButton *membersLeaveButton;
    void reloadGroups();
    void refreshMembersPanel();
    void createGroupDialog();
    void startDirectDialog();
    void addGroupInviteBar(const QString& key);
    void groupAction(const QString& key, const QString& what);

    void updateContactTypingDisplay();
    void refreshComposerIcons();
};

#endif // CHATWIDGET_H
