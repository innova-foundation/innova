#include "stakingpage.h"
#include "walletmodel.h"
#include "guiutil.h"
#include "optionsmodel.h"
#include "bitcoinunits.h"
#include "base58.h"
#include "main.h"
#include "wallet.h"
#include "init.h"
#include "privacyuipolicy.h"
#include "stakinguipolicy.h"
#include "iv5rpcbridge.h"
#include "finality.h"

#include <memory>

#include <QLabel>
#include <QComboBox>
#include <QPushButton>
#include <QLineEdit>
#include <QStackedWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGroupBox>
#include <QTableWidget>
#include <QHeaderView>
#include <QTimer>
#include <QPointer>
#include <QMessageBox>
#include <QFont>
#include <QScrollArea>
#include <QTabWidget>
#include <QFrame>
#include <QGridLayout>

StakingPage::StakingPage(QWidget *parent) :
    QWidget(parent),
    model(0),
    updateTimer(0),
    legacyPrivateModesEnabled(false)
{
    QVBoxLayout *mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(20, 20, 20, 20);

    // Status section (always visible)
    QGroupBox *statusGroup = new QGroupBox(tr("Staking Status"));
    QVBoxLayout *statusLayout = new QVBoxLayout(statusGroup);

    labelStakingMode = new QLabel(tr("Mode: Transparent"));
    QFont boldFont = labelStakingMode->font();
    boldFont.setBold(true);
    labelStakingMode->setFont(boldFont);
    statusLayout->addWidget(labelStakingMode);

    labelStakingStatus = new QLabel(tr("Status: Checking..."));
    statusLayout->addWidget(labelStakingStatus);

    labelStakingBalance = new QLabel(tr("Staking Balance: 0.00 INN"));
    statusLayout->addWidget(labelStakingBalance);

    labelPrivateModeStatus = new QLabel();
    labelPrivateModeStatus->setWordWrap(true);
    statusLayout->addWidget(labelPrivateModeStatus);

    labelFinalityVote = new QLabel();
    labelFinalityVote->setWordWrap(true);
    statusLayout->addWidget(labelFinalityVote);
    btnPrepareVoteNote = new QPushButton(tr("Prepare voting note..."));
    btnPrepareVoteNote->setToolTip(tr("Shield coins from one transparent address into a note "
                                      "designated for private finality voting"));
    statusLayout->addWidget(btnPrepareVoteNote);
    connect(btnPrepareVoteNote, SIGNAL(clicked()), this, SLOT(onPrepareVoteNoteClicked()));

    mainLayout->addWidget(statusGroup);

    // Tab-based staking modes (replaces dropdown + stacked widget)
    stakingTabs = new QTabWidget();
    stakingTabs->setDocumentMode(true);

    setupTransparentPanel();
    setupNullStakePanel();
    setupColdStakingPanel();
    setupNullStakeColdPanel();

    stakingTabs->addTab(transparentPanel, tr("Transparent"));
    stakingTabs->addTab(nullstakePanel, tr("NullStake"));
    stakingTabs->addTab(coldStakingPanel, tr("Cold Staking"));
    stakingTabs->addTab(nullstakeColdPanel, tr("Private Cold Stake"));

    applyPrivacyPolicy();

    mainLayout->addWidget(stakingTabs);

    connect(stakingTabs, SIGNAL(currentChanged(int)), this, SLOT(onStakingModeChanged(int)));

    updateTimer = new QTimer(this);
    connect(updateTimer, SIGNAL(timeout()), this, SLOT(updateStakingStatus()));
    updateTimer->start(10000); // 10 second refresh
}

StakingPage::~StakingPage()
{
    if (updateTimer)
    {
        updateTimer->stop();
        updateTimer = 0;
    }
}

void StakingPage::setupTransparentPanel()
{
    transparentPanel = new QWidget();
    QVBoxLayout *layout = new QVBoxLayout(transparentPanel);

    QGroupBox *group = new QGroupBox(tr("Transparent Staking"));
    QVBoxLayout *groupLayout = new QVBoxLayout(group);

    QLabel *infoLabel = new QLabel(tr(
        "Transparent staking uses your regular (non-shielded) coins. Since the DAG fork, "
        "stake votes on finality instead of producing blocks. Your coins remain visible "
        "on the blockchain while staking."));
    infoLabel->setWordWrap(true);
    groupLayout->addWidget(infoLabel);

    labelTransparentUTXOs = new QLabel(tr("Stakeable UTXOs: Checking..."));
    groupLayout->addWidget(labelTransparentUTXOs);

    labelTransparentWeight = new QLabel(tr("Staking Weight: Checking..."));
    groupLayout->addWidget(labelTransparentWeight);

    layout->addWidget(group);
    layout->addStretch();
}

void StakingPage::setupNullStakePanel()
{
    nullstakePanel = new QWidget();
    QVBoxLayout *outerLayout = new QVBoxLayout(nullstakePanel);
    outerLayout->setContentsMargins(0, 0, 0, 0);
    QScrollArea *nsScroll = new QScrollArea();
    nsScroll->setWidgetResizable(true);
    nsScroll->setFrameShape(QFrame::NoFrame);
    QWidget *nsContent = new QWidget();
    QVBoxLayout *layout = new QVBoxLayout(nsContent);

    QGroupBox *group = new QGroupBox(tr("NullStake Private Staking (V1/V2)"));
    QVBoxLayout *groupLayout = new QVBoxLayout(group);

    QLabel *infoLabel = new QLabel(tr(
        "NullStake uses your shielded (private) coins for staking via Zero-Knowledge proofs. "
        "The amount you stake, the rewards you earn, and your identity as a staker are all hidden. "
        "You need shielded coins to use this mode — shield some coins below."));
    infoLabel->setWordWrap(true);
    groupLayout->addWidget(infoLabel);

    labelShieldedBalance = new QLabel(tr("Shielded Balance: Checking..."));
    QFont bf = labelShieldedBalance->font(); bf.setBold(true);
    labelShieldedBalance->setFont(bf);
    groupLayout->addWidget(labelShieldedBalance);

    labelShieldedStatus = new QLabel("");
    labelShieldedStatus->setWordWrap(true);
    groupLayout->addWidget(labelShieldedStatus);

    // Shield coins section with amount choice
    QFrame *shieldFrame = new QFrame();
    shieldFrame->setFrameShape(QFrame::StyledPanel);
    shieldFrame->setFrameShadow(QFrame::Sunken);
    QGridLayout *shieldGrid = new QGridLayout(shieldFrame);
    shieldGrid->setSpacing(12);

    QLabel *shieldAmtLabel = new QLabel(tr("Amount to Shield:"));
    shieldAmtLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    editShieldAmount = new QLineEdit();
    editShieldAmount->setPlaceholderText(tr("0.00000000 (or * for entire balance)"));
    editShieldAmount->setMaximumWidth(280);
    shieldGrid->addWidget(shieldAmtLabel, 0, 0);
    shieldGrid->addWidget(editShieldAmount, 0, 1);

    btnShieldCoins = new QPushButton(tr("Shield Coins"));
    btnShieldCoins->setToolTip(tr("Move the specified amount to shielded pool for private staking"));
    btnShieldCoins->setMinimumSize(150, 0);
    connect(btnShieldCoins, SIGNAL(clicked()), this, SLOT(onShieldCoinsClicked()));
    shieldGrid->addWidget(btnShieldCoins, 1, 1);

    groupLayout->addWidget(shieldFrame);
    layout->addWidget(group);
    layout->addStretch();

    nsScroll->setWidget(nsContent);
    outerLayout->addWidget(nsScroll);
}

void StakingPage::setupColdStakingPanel()
{
    coldStakingPanel = new QWidget();
    QVBoxLayout *outerLayout = new QVBoxLayout(coldStakingPanel);
    outerLayout->setContentsMargins(0, 0, 0, 0);

    QScrollArea *scrollArea = new QScrollArea();
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);

    QWidget *scrollContent = new QWidget();
    QVBoxLayout *layout = new QVBoxLayout(scrollContent);

    QGroupBox *infoGroup = new QGroupBox(tr("What is Cold Staking?"));
    QVBoxLayout *infoLayout = new QVBoxLayout(infoGroup);

    labelColdStakingInfo = new QLabel(tr(
        "Cold staking lets you earn staking rewards while keeping your spending keys "
        "completely offline. Your coins stay in your control - only the ability to stake "
        "is delegated to a hot node (typically a VPS).\n\n"
        "How it works:\n"
        "1. Create a staking address on your VPS node\n"
        "2. Delegate coins to that address from this wallet\n"
        "3. The VPS node stakes on your behalf 24/7\n"
        "4. Rewards go to your wallet, not the VPS\n"
        "5. You can revoke the delegation anytime\n\n"
        "Your Qt wallet can stay completely offline after delegation.\n"
        "The VPS staker node CANNOT spend your coins."));
    labelColdStakingInfo->setWordWrap(true);
    infoLayout->addWidget(labelColdStakingInfo);

    layout->addWidget(infoGroup);

    QGroupBox *setupGroup = new QGroupBox(tr("VPS Setup Instructions"));
    QVBoxLayout *setupLayout = new QVBoxLayout(setupGroup);

    labelColdInstructions = new QLabel(tr(
        "On your VPS, run these commands:\n\n"
        "  innovad -staking=1\n"
        "  innova-cli getnewstakingaddress\n\n"
        "Copy the staking address from your VPS and paste it below."));
    labelColdInstructions->setWordWrap(true);
    labelColdInstructions->setTextInteractionFlags(Qt::TextSelectableByMouse);
    setupLayout->addWidget(labelColdInstructions);

    layout->addWidget(setupGroup);

    QGroupBox *delegateGroup = new QGroupBox(tr("Delegate Coins"));
    QVBoxLayout *delegateLayout = new QVBoxLayout(delegateGroup);

    QHBoxLayout *addrRow = new QHBoxLayout();
    addrRow->addWidget(new QLabel(tr("VPS Staking Address:")));
    editStakerAddress = new QLineEdit();
    editStakerAddress->setPlaceholderText(tr("Paste staking address from your VPS"));
    addrRow->addWidget(editStakerAddress);
    delegateLayout->addLayout(addrRow);

    QHBoxLayout *amountRow = new QHBoxLayout();
    amountRow->addWidget(new QLabel(tr("Amount to Delegate:")));
    editDelegateAmount = new QLineEdit();
    editDelegateAmount->setPlaceholderText(tr("Amount in INN"));
    amountRow->addWidget(editDelegateAmount);
    delegateLayout->addLayout(amountRow);

    btnDelegate = new QPushButton(tr("Delegate Stake"));
    btnDelegate->setToolTip(tr("Delegate the specified amount to the VPS staking address"));
    btnDelegate->setMaximumWidth(200);
    connect(btnDelegate, SIGNAL(clicked()), this, SLOT(onDelegateClicked()));
    delegateLayout->addWidget(btnDelegate);

    layout->addWidget(delegateGroup);

    QGroupBox *activeGroup = new QGroupBox(tr("Active Delegations"));
    QVBoxLayout *activeLayout = new QVBoxLayout(activeGroup);

    labelColdBalance = new QLabel(tr("Total Delegated: 0.00 INN"));
    QFont boldFont = labelColdBalance->font();
    boldFont.setBold(true);
    labelColdBalance->setFont(boldFont);
    activeLayout->addWidget(labelColdBalance);

    labelColdStatus = new QLabel();
    labelColdStatus->setWordWrap(true);
    activeLayout->addWidget(labelColdStatus);

    tableDelegations = new QTableWidget(0, 5);
    tableDelegations->setHorizontalHeaderLabels(
        QStringList() << tr("Amount") << tr("Staker Address") << tr("Owner Address")
                      << tr("This Wallet Is") << tr("Confirmations"));
    tableDelegations->horizontalHeader()->setStretchLastSection(true);
    tableDelegations->setSelectionBehavior(QAbstractItemView::SelectRows);
    tableDelegations->setSelectionMode(QAbstractItemView::SingleSelection);
    tableDelegations->setEditTriggers(QAbstractItemView::NoEditTriggers);
    tableDelegations->setMinimumHeight(150);
    activeLayout->addWidget(tableDelegations);

    QHBoxLayout *btnRow = new QHBoxLayout();
    btnRefreshDelegations = new QPushButton(tr("Refresh"));
    connect(btnRefreshDelegations, SIGNAL(clicked()), this, SLOT(onRefreshDelegations()));
    btnRow->addWidget(btnRefreshDelegations);
    btnRevokeDelegation = new QPushButton(tr("Revoke Selected"));
    btnRevokeDelegation->setToolTip(tr("Spend the selected delegation back to a new address of this wallet"));
    connect(btnRevokeDelegation, SIGNAL(clicked()), this, SLOT(onRevokeDelegation()));
    btnRow->addWidget(btnRevokeDelegation);
    btnRow->addStretch();
    activeLayout->addLayout(btnRow);

    layout->addWidget(activeGroup);

    scrollArea->setWidget(scrollContent);
    outerLayout->addWidget(scrollArea);
}

void StakingPage::setupNullStakeColdPanel()
{
    nullstakeColdPanel = new QWidget();
    QVBoxLayout *outerLayout = new QVBoxLayout(nullstakeColdPanel);
    outerLayout->setContentsMargins(0, 0, 0, 0);

    QScrollArea *scrollArea = new QScrollArea();
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);

    QWidget *scrollContent = new QWidget();
    QVBoxLayout *layout = new QVBoxLayout(scrollContent);

    QGroupBox *infoGroup = new QGroupBox(tr("NullStake V3 — Private Cold Staking"));
    QVBoxLayout *infoLayout = new QVBoxLayout(infoGroup);

    QLabel *infoLabel = new QLabel(tr(
        "Private Cold Staking combines the privacy of NullStake with the convenience of cold staking. "
        "Your shielded coins are delegated to a VPS staker, but the spending keys stay offline "
        "and the staking amount remains hidden via Zero-Knowledge proofs.\n\n"
        "How it works:\n"
        "1. Shield coins into your private pool\n"
        "2. Generate a staking address on your VPS\n"
        "3. Delegate your shielded coins to the VPS staker\n"
        "4. The VPS stakes privately on your behalf 24/7\n"
        "5. Rewards go to your shielded wallet\n"
        "6. Revoke anytime — VPS cannot spend your coins"));
    infoLabel->setWordWrap(true);
    infoLayout->addWidget(infoLabel);
    layout->addWidget(infoGroup);

    QGroupBox *delegateGroup = new QGroupBox(tr("Private Delegation"));
    QVBoxLayout *delegateLayout = new QVBoxLayout(delegateGroup);

    QFrame *formFrame = new QFrame();
    formFrame->setFrameShape(QFrame::StyledPanel);
    formFrame->setFrameShadow(QFrame::Sunken);
    QGridLayout *grid = new QGridLayout(formFrame);
    grid->setSpacing(12);

    QLabel *stakerLabel = new QLabel(tr("VPS Staker Address:"));
    stakerLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    editNullColdStakerAddr = new QLineEdit();
    editNullColdStakerAddr->setPlaceholderText(tr("Paste staking address from your VPS"));
    editNullColdStakerAddr->setFont(QFont("monospace"));
    grid->addWidget(stakerLabel, 0, 0);
    grid->addWidget(editNullColdStakerAddr, 0, 1);

    QLabel *amtLabel = new QLabel(tr("Amount:"));
    amtLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    editNullColdAmount = new QLineEdit();
    editNullColdAmount->setPlaceholderText(tr("0.00000000"));
    editNullColdAmount->setMaximumWidth(220);
    grid->addWidget(amtLabel, 1, 0);
    grid->addWidget(editNullColdAmount, 1, 1);

    delegateLayout->addWidget(formFrame);

    QHBoxLayout *btnRow = new QHBoxLayout();
    btnNullColdDelegate = new QPushButton(tr("Delegate Privately"));
    btnNullColdDelegate->setMinimumSize(150, 0);
    btnNullColdDelegate->setStyleSheet("QPushButton { background-color: #9C27B0; color: white; }");
    connect(btnNullColdDelegate, SIGNAL(clicked()), this, SLOT(onNullColdDelegateClicked()));
    btnRow->addWidget(btnNullColdDelegate);
    btnRow->addStretch();
    delegateLayout->addLayout(btnRow);

    layout->addWidget(delegateGroup);
    layout->addStretch();

    scrollArea->setWidget(scrollContent);
    outerLayout->addWidget(scrollArea);
}

void StakingPage::setModel(WalletModel *model)
{
    this->model = model;
    if (model)
    {
        applyPrivacyPolicy();
        int initialMode;
        {
            LOCK(cs_stakingMode);
            initialMode = (int)nStakingMode;
        }

        bool modeWasCoerced = false;
        if (StakingUiPolicy::CoreModeForTabIndex(initialMode) < 0 ||
            (StakingUiPolicy::IsLegacyPrivateTab(initialMode) &&
             !legacyPrivateModesEnabled))
        {
            initialMode = 0;
            modeWasCoerced = true;
        }
        stakingTabs->setCurrentIndex(initialMode);

        if (modeWasCoerced && model->getOptionsModel())
        {
            model->getOptionsModel()->setData(
                model->getOptionsModel()->index(OptionsModel::StakingModeOpt),
                QVariant(0), Qt::EditRole);
        }

        if (model->getOptionsModel())
        {
            connect(model->getOptionsModel(), SIGNAL(stakingModeChanged(int)),
                    stakingTabs, SLOT(setCurrentIndex(int)));
        }

        updateStakingStatus();
        updateBalances();
        onRefreshDelegations();
    }
}

void StakingPage::onStakingModeChanged(int index)
{
    const int modeIdx = StakingUiPolicy::CoreModeForTabIndex(index);
    if (modeIdx < 0)
        return;
    if (StakingUiPolicy::IsLegacyPrivateTab(index) &&
        !legacyPrivateModesEnabled)
    {
        // Viewable so the tab can say which gate holds it, but selecting it
        // must not switch the node's staking mode or persist the choice.
        updateModeDescription(index);
        return;
    }

    {
        LOCK(cs_stakingMode);
        nStakingMode = (StakingMode)modeIdx;
    }

    updateModeDescription(index);

    if (model && model->getOptionsModel())
    {
        model->getOptionsModel()->setData(
            model->getOptionsModel()->index(OptionsModel::StakingModeOpt),
            QVariant(index), Qt::EditRole);
    }

    updateBalances();
}

void StakingPage::updateModeDescription(int mode)
{
    labelStakingMode->setText(
        tr(StakingUiPolicy::ModeDescriptionSource(mode)));
}

void StakingPage::applyPrivacyPolicy()
{
    const int currentHeight = pindexBest ? pindexBest->nHeight : 0;
    const PrivacyUiPolicy::Decision decision =
        PrivacyUiPolicy::EvaluateLegacyControls(
            fRegTest, IsBoundaryBActiveAtHeight(currentHeight), false);
    legacyPrivateModesEnabled = decision.legacyControlsEnabled;

    // The tabs stay reachable so both modes remain discoverable and can say why
    // they are unavailable. Only the controls that would move coins are held
    // back, so a disabled mode explains itself instead of vanishing.
    stakingTabs->setTabEnabled(1, true);
    stakingTabs->setTabEnabled(3, true);
    if (btnShieldCoins)
        btnShieldCoins->setEnabled(legacyPrivateModesEnabled);
    if (btnNullColdDelegate)
        btnNullColdDelegate->setEnabled(legacyPrivateModesEnabled);
    if (editNullColdStakerAddr)
        editNullColdStakerAddr->setEnabled(legacyPrivateModesEnabled);
    if (editNullColdAmount)
        editNullColdAmount->setEnabled(legacyPrivateModesEnabled);

    QString notice;
    switch (decision.state)
    {
    case PrivacyUiPolicy::State::LegacyRegtestOnly:
        notice = tr("Legacy private staking is enabled for regtest historical testing only.");
        break;
    case PrivacyUiPolicy::State::VNextScreenRequired:
        notice = tr("Boundary B is active at block %1 and the chain is at block %2, so the "
                    "legacy NullStake format is permanently quarantined. Private staking "
                    "moves to IV5 note voting; see IDAG > Finality.")
                     .arg(FORK_HEIGHT_BOUNDARY_B)
                     .arg(currentHeight);
        break;
    case PrivacyUiPolicy::State::LegacyQuarantinedPendingVNext:
    default:
        notice = tr("Private staking is not available on this network yet. NullStake V3 "
                    "activates at block %1 and Boundary B at block %2; the chain is at "
                    "block %3. The controls unlock once those gates pass.")
                     .arg(FORK_HEIGHT_NULLSTAKE_V3)
                     .arg(FORK_HEIGHT_BOUNDARY_B)
                     .arg(currentHeight);
        break;
    }
    labelPrivateModeStatus->setText(notice);
    stakingTabs->setTabToolTip(1, notice);
    stakingTabs->setTabToolTip(3, notice);
}

void StakingPage::updateStakingStatus()
{
    if (!model)
        return;

    bool fStaking = GetBoolArg("-staking", true);
    bool fLocked = pwalletMain ? pwalletMain->IsLocked() : true;
    bool fConnected;
    {
        TRY_LOCK(cs_vNodes, lockNodes);
        if (!lockNodes)
            return; // Skip this update if lock is contended
        fConnected = !vNodes.empty();
    }
    bool fSyncing = IsInitialBlockDownload();

    if (!fStaking)
        labelStakingStatus->setText(tr("Status: Staking is disabled (-staking=0)"));
    else if (fLocked)
        labelStakingStatus->setText(tr("Status: Wallet is locked. Unlock for staking."));
    else if (!fConnected)
        labelStakingStatus->setText(tr("Status: Not connected to any peers."));
    else if (fSyncing)
        labelStakingStatus->setText(tr("Status: Synchronizing blockchain..."));
    else
        labelStakingStatus->setText(tr("Status: Staking active"));

    updateFinalityVoteStatus();

    // A refresh skipped on lock contention catches up here; the balance getters walk
    // the whole wallet, so only while the page is shown.
    if (isVisible())
        updateBalances();
}

void StakingPage::updateFinalityVoteStatus()
{
    if (!pwalletMain)
        return;
    TRY_LOCK(cs_main, lockMain);
    if (!lockMain)
        return;
    TRY_LOCK(pwalletMain->cs_wallet, lockWallet);
    if (!lockWallet)
        return;
    const int nHeight = nBestHeight;
    const int nNextEpoch = GetEpochForHeight(nHeight + 1);
    const bool fPrivate = IsPrivateFinalityActiveForEpoch(nNextEpoch);
    const int nFirst = GetFirstPrivateFinalityEpoch();
    btnPrepareVoteNote->setVisible(IsIV5NoteVoteConfigured());
    if (!IsPrivateFinalityConfigured() || nFirst < 0)
    {
        labelFinalityVote->clear();
        return;
    }
    const QString strRetired = tr("Transparent finality voting retired at block %1.")
        .arg((qlonglong)GetEpochBoundaryHeight64(nFirst));
    const std::string strMode = GetConfiguredFinalityVoteMode();
    const FinalityVoteLane lane = GetFinalityVoteLaneForEpoch(strMode, nNextEpoch);
    QString strLane = lane == FINALITY_VOTE_LANE_ANONYMOUS ? tr("Private (note)")
                    : (lane == FINALITY_VOTE_LANE_IDENTITY ? tr("Transparent") : tr("None"));
    const int64_t nFloor = GetFinalityMinVoteWeight(nHeight + 1);
    // The count derives a key image per note; recompute only when its inputs change.
    {
        TRY_LOCK(pwalletMain->cs_shielded, lockShielded);
        if (!lockShielded)
            return;
        const size_t nNotes = pwalletMain->GetPrivacyVNextNoteCount();
        if (!fVoteCountValid || nVoteCountHeight != nHeight || nVoteCountNotes != nNotes ||
            nVoteCountFloor != nFloor)
        {
            nVoteCountDesignated = pwalletMain->CountOwnedDesignatedVoteNotes(
                nFloor, nHeight, nVoteCountEligible, nVoteCountDelay);
            nVoteCountHeight = nHeight;
            nVoteCountNotes = nNotes;
            nVoteCountFloor = nFloor;
            fVoteCountValid = true;
        }
    }
    const int nEligible = nVoteCountEligible;
    const int nDelay = nVoteCountDelay;
    const int nDesignated = nVoteCountDesignated;
    QString strStatus;
    if (pwalletMain->IsLocked())
        strStatus = tr("wallet locked");
    else if (fWalletUnlockStakingOnly)
        strStatus = tr("unlocked for staking only; provisioning needs a full unlock");
    else if (strMode == "auto" && nDesignated == 0 && !GetBoolArg("-finalityvoteanynote", false))
        strStatus = tr("no designated voting note");
    else if (nEligible == 0 && nDelay > 0)
        strStatus = tr("voting note delay: %1 blocks remaining").arg(nDelay);
    else if (nEligible > 0)
        strStatus = tr("ready to vote");
    else
        strStatus = tr("no eligible note yet");
    labelFinalityVote->setText((fPrivate ? strRetired + " " : QString()) +
                               tr("Finality lane: %1 (%2).").arg(strLane, strStatus));
}

struct VoteNoteBuild
{
    bool fBuilt = false;
    CWalletTx wtx;
    int64_t nVoteNote = 0;
    int64_t nInput = 0;
    QString strSource;
    QString strWarning;
    QString strError;
};

void StakingPage::onPrepareVoteNoteClicked()
{
    if (!pwalletMain)
        return;
    if (pwalletMain->IsLocked() || fWalletUnlockStakingOnly)
    {
        QMessageBox::warning(this, tr("Prepare voting note"),
                             tr("Unlock the wallet fully (not for staking only) first."));
        return;
    }
    if (fVoteNotePending)
        return;
    fVoteNotePending = true;
    btnPrepareVoteNote->setEnabled(false);
    // The build proves a shield; run it on the pool.
    Iv5Rpc::RunLongAsync(this, []() {
        VoteNoteBuild r;
        if (fShutdown || !pwalletMain)
            return r;
        std::string strWarning, strError;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            const CVoteProvisionState state = pwalletMain->GetVoteProvisionState();
            r.fBuilt = pwalletMain->BuildVoteProvisionShield(state.strFromAddress, state.nAmount, false,
                                                             r.wtx, r.nVoteNote, strWarning, strError);
            if (r.fBuilt)
            {
                for (size_t i = 0; i < r.wtx.vin.size(); ++i)
                {
                    std::map<uint256, CWalletTx>::const_iterator it =
                        pwalletMain->mapWallet.find(r.wtx.vin[i].prevout.hash);
                    if (it == pwalletMain->mapWallet.end() || r.wtx.vin[i].prevout.n >= it->second.vout.size())
                        continue;
                    const CTxOut& out = it->second.vout[r.wtx.vin[i].prevout.n];
                    r.nInput += out.nValue;
                    CTxDestination dest;
                    if (i == 0 && ExtractDestination(out.scriptPubKey, dest))
                        r.strSource = QString::fromStdString(CBitcoinAddress(dest).ToString());
                }
            }
        }
        r.strWarning = QString::fromStdString(strWarning);
        r.strError = QString::fromStdString(strError);
        return r;
    }, [this](const VoteNoteBuild& r) {
        fVoteNotePending = false;
        btnPrepareVoteNote->setEnabled(true);
        showVoteNote(r);
    });
}

void StakingPage::showVoteNote(const VoteNoteBuild& r)
{
    if (!pwalletMain)
        return;
    if (!r.fBuilt)
    {
        QMessageBox::warning(this, tr("Prepare voting note"), r.strError);
        return;
    }
    CWalletTx wtx = r.wtx;
    const int64_t nVoteNote = r.nVoteNote;
    const int64_t nInput = r.nInput;
    const QString strSource = r.strSource.isEmpty() ? tr("unknown") : r.strSource;
    std::string strError;
    int unit = BitcoinUnits::BTC;
    if (model && model->getOptionsModel())
        unit = model->getOptionsModel()->getDisplayUnit();
    QString strText = tr("This shields %1 from address %2 into a voting note of %3 and a "
                         "private remainder. Shielding is one-way: the coins cannot return to "
                         "the transparent address. The note votes in private finality and is "
                         "re-issued every epoch.")
        .arg(BitcoinUnits::formatWithUnit(unit, nInput), strSource,
             BitcoinUnits::formatWithUnit(unit, nVoteNote));
    if (!r.strWarning.isEmpty())
        strText += "\n\n" + r.strWarning;
    if (QMessageBox::question(this, tr("Prepare voting note"), strText,
                              QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel)
        != QMessageBox::Yes)
        return;
    if (!pwalletMain->CommitVoteProvisionShield(wtx, nVoteNote, strError))
        QMessageBox::warning(this, tr("Prepare voting note"), QString::fromStdString(strError));
    else
        QMessageBox::information(this, tr("Prepare voting note"),
                                 tr("The voting note is being created. It may vote after its "
                                    "first-vote delay."));
    updateFinalityVoteStatus();
}

namespace
{
struct StakingBalances
{
    qint64 nShielded = 0;
    qint64 nCold = 0;
};
struct ColdReply
{
    bool fInfo = false;
    Iv5Rpc::ColdStakingInfo info;
    QString infoError;
    bool fRows = false;
    QList<Iv5Rpc::ColdUtxo> rows;
    QString rowsError;
};
}

void StakingPage::updateBalances()
{
    if (!model || !pwalletMain)
        return;
    if (fBalancesPending)
    {
        fBalancesAgain = true;
        return;
    }
    fBalancesPending = true;
    const int mode = stakingTabs->currentIndex();
    // The shielded and cold getters walk the wallet; read them on the pool.
    Iv5Rpc::RunAsync(this, [mode]() {
        StakingBalances r;
        if (!fShutdown && pwalletMain)
        {
            if (mode == 1)
                r.nShielded = pwalletMain->GetPrivacyVNextBalance() +
                              pwalletMain->GetPrivacyVNextUnconfirmedBalance();
            else if (mode == 2)
                r.nCold = pwalletMain->GetColdStakingBalance();
        }
        return r;
    }, [this, mode](const StakingBalances& r) {
        fBalancesPending = false;
        if (mode == stakingTabs->currentIndex())
            applyBalances(mode, r.nShielded, r.nCold);
        if (fBalancesAgain)
        {
            fBalancesAgain = false;
            updateBalances();
        }
    });
}

void StakingPage::applyBalances(int mode, qint64 nShieldedIn, qint64 nColdIn)
{
    if (!model)
        return;
    int unit = BitcoinUnits::BTC;
    if (model->getOptionsModel())
        unit = model->getOptionsModel()->getDisplayUnit();

    switch(mode)
    {
    case 0: // Transparent
    {
        int64_t nBalance = model->getCachedSpendableBalance();
        labelStakingBalance->setText(tr("Staking Balance: %1")
            .arg(BitcoinUnits::formatWithUnit(unit, nBalance)));
        break;
    }
    case 1: // NullStake
    {
        int64_t nShielded = nShieldedIn;
        int64_t nTransparent = model->getCachedSpendableBalance();
        labelStakingBalance->setText(tr("Private Balance (IV5): %1")
            .arg(BitcoinUnits::formatWithUnit(unit, nShielded)));
        labelShieldedBalance->setText(tr("Private Balance (IV5): %1")
            .arg(BitcoinUnits::formatWithUnit(unit, nShielded)));

        // Shield button always enabled when transparent coins exist (ease of use)
        btnShieldCoins->setEnabled(nTransparent > 0);

        if (nShielded == 0 && nTransparent > 0)
        {
            labelShieldedStatus->setText(tr(
                "You have transparent coins but no shielded coins. "
                "Click 'Shield Coins' to move coins to the shielded pool for private staking."));
            labelShieldedStatus->setStyleSheet("QLabel { color: #CC6600; }");
        }
        else if (nShielded > 0 && nTransparent > 0)
        {
            labelShieldedStatus->setText(tr("Ready for private staking. You can shield more coins anytime."));
            labelShieldedStatus->setStyleSheet("QLabel { color: green; }");
        }
        else if (nShielded > 0)
        {
            labelShieldedStatus->setText(tr("Ready for private staking."));
            labelShieldedStatus->setStyleSheet("QLabel { color: green; }");
        }
        else
        {
            labelShieldedStatus->setText(tr("No coins available. Receive coins first."));
            labelShieldedStatus->setStyleSheet("");
        }
        break;
    }
    case 2: // Cold
    {
        int64_t nCold = nColdIn;
        labelStakingBalance->setText(tr("Cold Staking Balance: %1")
            .arg(BitcoinUnits::formatWithUnit(unit, nCold)));
        labelColdBalance->setText(tr("Total Delegated: %1")
            .arg(BitcoinUnits::formatWithUnit(unit, nCold)));
        break;
    }
    default:
        break;
    }
}

void StakingPage::onShieldCoinsClicked()
{
    if (!model || !pwalletMain)
        return;

    QString amountStr = editShieldAmount->text().trimmed();
    if (amountStr.isEmpty())
    {
        QMessageBox::warning(this, tr("Shield Coins"),
            tr("Please enter an amount to shield, or * to shield your entire balance."));
        return;
    }

    QMessageBox::StandardButton reply;
    reply = QMessageBox::question(this, tr("Shield Coins"),
        tr("Shield %1 to the shielded pool for private staking?\n\n"
           "A shielded address will be created automatically if you don't have one.\n"
           "Once shielded, NullStake will use these coins.").arg(amountStr),
        QMessageBox::Yes | QMessageBox::No);

    if (reply != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid())
        return;

    std::shared_ptr<WalletModel::UnlockContext> unlock =
        std::make_shared<WalletModel::UnlockContext>(ctx);
    QPointer<QWidget> button = qobject_cast<QWidget*>(sender());
    if (button)
        button->setEnabled(false);
    const QString fromAddr = (amountStr == "*") ? "*" : "";
    WalletModel* m = model;
    Iv5Rpc::RunAsyncOn(Iv5Rpc::ProvePool(), this, [m, fromAddr, amountStr]() {
        Iv5Rpc::CallReply r;
        r.fOk = m->shieldCoins(fromAddr, amountStr, r.result) == WalletModel::OK;
        return r;
    }, [this, unlock, button](const Iv5Rpc::CallReply& r) {
        if (button)
            button->setEnabled(true);
        if (r.fOk)
        {
            QMessageBox::information(this, tr("Shield Coins"),
                tr("Coins shielded successfully!\n\n%1\n\n"
                   "Your shielded balance will update after confirmation.").arg(r.result));
            editShieldAmount->clear();
            updateStakingStatus();
        }
        else
        {
            QMessageBox::warning(this, tr("Shield Coins"),
                tr("Failed to shield coins:\n\n%1").arg(r.result));
        }
    });
}

void StakingPage::onNullColdDelegateClicked()
{
    if (!model || !pwalletMain)
        return;

    QString stakerAddr = editNullColdStakerAddr->text().trimmed();
    QString amountStr = editNullColdAmount->text().trimmed();

    if (stakerAddr.isEmpty() || amountStr.isEmpty())
    {
        QMessageBox::warning(this, tr("Private Cold Staking"),
            tr("Please enter both the VPS staker address and the amount to delegate."));
        return;
    }

    QMessageBox::StandardButton reply;
    reply = QMessageBox::question(this, tr("Private Cold Delegation"),
        tr("Delegate %1 INN privately to VPS staker?\n\nStaker: %2\n\n"
           "Your spending keys stay offline. The VPS can only stake, not spend.")
           .arg(amountStr, stakerAddr.left(30) + "..."),
        QMessageBox::Yes | QMessageBox::No);

    if (reply == QMessageBox::Yes)
    {
        WalletModel::UnlockContext ctx(model->requestUnlock());
        if (!ctx.isValid())
            return;
        std::shared_ptr<WalletModel::UnlockContext> unlock =
            std::make_shared<WalletModel::UnlockContext>(ctx);
        QPointer<QWidget> button = qobject_cast<QWidget*>(sender());
        if (button)
            button->setEnabled(false);
        const QStringList args = QStringList() << stakerAddr << amountStr;
        Iv5Rpc::RunAsyncOn(Iv5Rpc::ProvePool(), this, [args]() {
            Iv5Rpc::CallReply r;
            r.result = GUIUtil::executeRpc("n_delegatestake", args, r.fOk);
            return r;
        }, [this, unlock, button](const Iv5Rpc::CallReply& r) {
            if (button)
                button->setEnabled(true);
            if (r.fOk)
                QMessageBox::information(this, tr("Private Cold Staking"),
                    tr("Delegation submitted.\n\n%1").arg(r.result));
            else
                QMessageBox::warning(this, tr("Private Cold Staking"),
                    tr("Delegation failed:\n\n%1").arg(r.result));
        });
    }
}

void StakingPage::onDelegateClicked()
{
    if (!model || !pwalletMain)
        return;

    QString stakerAddr = editStakerAddress->text().trimmed();
    QString amountStr = editDelegateAmount->text().trimmed();

    if (stakerAddr.isEmpty())
    {
        QMessageBox::warning(this, tr("Delegation Error"),
            tr("Please enter the VPS staking address."));
        return;
    }

    if (amountStr.isEmpty())
    {
        QMessageBox::warning(this, tr("Delegation Error"),
            tr("Please enter the amount to delegate."));
        return;
    }

    bool ok;
    double amountDbl = amountStr.toDouble(&ok);
    if (!ok || amountDbl <= 0 || amountDbl > 18000000.0) // MAX_MONEY is ~18M INN
    {
        QMessageBox::warning(this, tr("Delegation Error"),
            tr("Invalid amount. Please enter a positive number up to 18,000,000 INN."));
        return;
    }
    int64_t nAmount = (int64_t)(amountDbl * COIN + 0.5);
    if (nAmount <= 0 || nAmount > MAX_MONEY)
    {
        QMessageBox::warning(this, tr("Delegation Error"),
            tr("Amount out of valid range."));
        return;
    }

    CBitcoinAddress addrCheck(stakerAddr.toStdString());
    if (!addrCheck.IsValid())
    {
        QMessageBox::warning(this, tr("Delegation Error"),
            tr("Invalid staking address. Please check the address and try again."));
        return;
    }

    QMessageBox::StandardButton reply;
    reply = QMessageBox::question(this, tr("Confirm Delegation"),
        tr("Delegate %1 INN to staker address:\n%2\n\n"
           "The VPS will stake these coins on your behalf. "
           "You can revoke this delegation at any time.\n\nProceed?")
           .arg(amountStr, stakerAddr),
        QMessageBox::Yes | QMessageBox::No);

    if (reply == QMessageBox::Yes)
    {
        WalletModel::UnlockContext ctx(model->requestUnlock());
        if (!ctx.isValid())
            return;
        std::shared_ptr<WalletModel::UnlockContext> unlock =
            std::make_shared<WalletModel::UnlockContext>(ctx);
        QStringList args; args << stakerAddr << amountStr;
        btnDelegate->setEnabled(false);
        btnDelegate->setText(tr("Delegating..."));
        Iv5Rpc::CallLongAsync(this, "delegatestake", args, [this, unlock](const Iv5Rpc::CallReply& r) {
            btnDelegate->setEnabled(true);
            btnDelegate->setText(tr("Delegate Stake"));
            if (!r.fOk)
            {
                QMessageBox::warning(this, tr("Delegate Stake"),
                    tr("Delegation failed:\n\n%1").arg(r.error));
                return;
            }
            QString txid, owner;
            Iv5Rpc::ReadField(r.result, "txid", txid);
            Iv5Rpc::ReadField(r.result, "owner_address", owner);
            QMessageBox::information(this, tr("Delegate Stake"),
                tr("Cold-staking delegation submitted.\n\nTransaction: %1\nOwner address: %2")
                    .arg(txid, owner));
            editDelegateAmount->clear();
            onRefreshDelegations();
        });
    }
}

void StakingPage::onRevokeDelegation()
{
    if (!model)
        return;

    const int row = tableDelegations->currentRow();
    QTableWidgetItem *item = row >= 0 ? tableDelegations->item(row, 0) : 0;
    if (!item)
    {
        QMessageBox::warning(this, tr("Revoke Delegation"), tr("Select a delegation first."));
        return;
    }
    const QString txid = item->data(Qt::UserRole).toString();
    const int vout = item->data(Qt::UserRole + 1).toInt();
    const bool fOwner = item->data(Qt::UserRole + 2).toBool();
    if (!fOwner)
    {
        QMessageBox::warning(this, tr("Revoke Delegation"),
            tr("This wallet is only the staker for that delegation. Only the owner's wallet "
               "can revoke it."));
        return;
    }

    int unit = BitcoinUnits::BTC;
    if (model->getOptionsModel())
        unit = model->getOptionsModel()->getDisplayUnit();

    if (QMessageBox::question(this, tr("Revoke Delegation"),
            tr("Revoke the delegation of %1?\n\nOutput: %2:%3\n\n"
               "The full amount less a %4 fee returns to a new address of this wallet, and "
               "the staker can no longer stake it.")
                .arg(item->text(), txid).arg(vout)
                .arg(BitcoinUnits::formatWithUnit(unit, MIN_TX_FEE)),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return;

    WalletModel::UnlockContext ctx(model->requestUnlock());
    if (!ctx.isValid())
        return;

    std::shared_ptr<WalletModel::UnlockContext> unlock =
        std::make_shared<WalletModel::UnlockContext>(ctx);
    btnRevokeDelegation->setEnabled(false);
    Iv5Rpc::CallLongAsync(this, "revokecoldstaking", QStringList() << txid << QString::number(vout),
                          [this, unlock](const Iv5Rpc::CallReply& r) {
        btnRevokeDelegation->setEnabled(true);
        if (!r.fOk)
        {
            QMessageBox::warning(this, tr("Revoke Delegation"),
                tr("Revocation failed:\n\n%1").arg(r.error));
            return;
        }
        QString revokeTxid;
        Iv5Rpc::ReadField(r.result, "txid", revokeTxid);
        QMessageBox::information(this, tr("Revoke Delegation"),
            tr("Revocation submitted.\n\nTransaction: %1").arg(revokeTxid));
        onRefreshDelegations();
    });
}

void StakingPage::onRefreshDelegations()
{
    if (!model)
        return;

    if (fColdPending)
    {
        fColdAgain = true;
        return;
    }
    fColdPending = true;
    Iv5Rpc::RunAsync(this, []() {
        ColdReply r;
        r.fInfo = Iv5Rpc::FetchColdStaking(r.info, r.infoError);
        r.fRows = Iv5Rpc::FetchColdUtxos(r.rows, r.rowsError);
        return r;
    }, [this](const ColdReply& r) {
        fColdPending = false;
        showDelegations(r.fInfo, r.info, r.infoError, r.fRows, r.rows, r.rowsError);
        if (fColdAgain)
        {
            fColdAgain = false;
            onRefreshDelegations();
        }
    });
}

void StakingPage::showDelegations(bool fInfo, const Iv5Rpc::ColdStakingInfo& info,
                                  const QString& infoError, bool fRows,
                                  const QList<Iv5Rpc::ColdUtxo>& rows, const QString& error)
{
    if (!model)
        return;
    tableDelegations->setRowCount(0);

    int unit = BitcoinUnits::BTC;
    if (model->getOptionsModel())
        unit = model->getOptionsModel()->getDisplayUnit();

    if (fInfo)
    {
        labelColdBalance->setText(tr("Total Delegated: %1")
            .arg(BitcoinUnits::formatWithUnit(unit, (qint64)(info.dBalance * COIN + 0.5))));
        QString status = info.fEnabled
            ? tr("Cold staking is active (from block %1).").arg(info.nForkHeight)
            : tr("Cold staking activates at block %1; the chain is at block %2.")
                  .arg(info.nForkHeight).arg(info.nHeight);
        status += " " + tr("This wallet owns %1 and stakes for %2 delegation output(s).")
                            .arg(info.nOwnerUtxos).arg(info.nStakerUtxos);
        labelColdStatus->setText(status);
        btnDelegate->setEnabled(info.fEnabled);
    }
    else
    {
        labelColdStatus->setText(tr("getcoldstakinginfo failed: %1").arg(infoError));
    }

    if (!fRows)
    {
        labelColdStatus->setText(labelColdStatus->text() + "\n" +
                                 tr("listcoldutxos failed: %1").arg(error));
        btnRevokeDelegation->setEnabled(false);
        return;
    }

    for (int i = 0; i < rows.size(); i++)
    {
        const Iv5Rpc::ColdUtxo& r = rows.at(i);
        tableDelegations->insertRow(i);
        QTableWidgetItem *amount = new QTableWidgetItem(
            BitcoinUnits::formatWithUnit(unit, (qint64)(r.dAmount * COIN + 0.5)));
        amount->setData(Qt::UserRole, r.strTxid);
        amount->setData(Qt::UserRole + 1, r.nVout);
        amount->setData(Qt::UserRole + 2, r.fIsOwner);
        amount->setToolTip(tr("%1:%2").arg(r.strTxid).arg(r.nVout));
        tableDelegations->setItem(i, 0, amount);
        tableDelegations->setItem(i, 1, new QTableWidgetItem(r.strStaker));
        tableDelegations->setItem(i, 2, new QTableWidgetItem(r.strOwner));
        QString role = r.fIsOwner && r.fIsStaker ? tr("owner and staker")
                     : r.fIsOwner ? tr("owner") : tr("staker");
        tableDelegations->setItem(i, 3, new QTableWidgetItem(role));
        tableDelegations->setItem(i, 4, new QTableWidgetItem(QString::number(r.nConfirmations)));
    }
    tableDelegations->resizeColumnsToContents();
    btnRevokeDelegation->setEnabled(!rows.isEmpty());
    if (rows.isEmpty())
        labelColdStatus->setText(labelColdStatus->text() + " " +
                                 tr("No delegation outputs in this wallet."));
}
