//! Matrix: confirm a device or a person by comparing seven emojis on both
//! screens (the "SAS" check of Matrix). Each check runs as its own task and
//! tells the window where it stands.

use std::time::Duration;

use futures_util::StreamExt;
use matrix_sdk::{
    encryption::verification::{
        SasState, SasVerification, Verification, VerificationRequest, VerificationRequestState,
    },
    ruma::{
        events::{
            key::verification::request::ToDeviceKeyVerificationRequestEvent,
            room::message::{MessageType, OriginalSyncRoomMessageEvent},
        },
        OwnedUserId, UserId,
    },
    Client,
};

use crate::{
    i18n::t,
    matrix::{Emit, MatrixEvent},
};

/// Nobody answers a check for longer than this: it is dropped.
const PATIENCE: Duration = Duration::from_secs(10 * 60);
/// How long the asked side waits for the other one to begin with the emojis.
const THEY_BEGIN: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, PartialEq)]
pub enum VerifyStep {
    /// Someone asks me to compare emojis; I have not answered yet.
    Incoming,
    /// Waiting for the other side.
    Waiting,
    /// The seven emojis (symbol, name) to compare.
    Emojis(Vec<(String, String)>),
    /// I said they match; the other side has not yet.
    Confirmed,
    Done,
    /// Ended without success, with the reason.
    Cancelled(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct VerifyUpdate {
    /// The other side (my own id when it is another device of mine).
    pub user: String,
    /// Names this check in the commands.
    pub flow: String,
    /// Another device of my own account.
    pub own: bool,
    pub step: VerifyStep,
}

/// The name of an emoji in the language of the app.
fn emoji_name(description: &str) -> String {
    let key = format!("native.sas.{}", description.replace(' ', ""));
    let text = t(&key);
    if text == key {
        description.to_string()
    } else {
        text
    }
}

struct Report {
    emit: Emit,
    user: String,
    flow: String,
    own: bool,
}

impl Report {
    fn send(&self, step: VerifyStep) {
        self.emit.send(MatrixEvent::Verify(VerifyUpdate {
            user: self.user.clone(),
            flow: self.flow.clone(),
            own: self.own,
            step,
        }));
    }
}

/// Listens for checks other devices and people ask for.
pub(crate) fn listen(client: &Client, emit: &Emit) {
    let for_devices = emit.clone();
    client.add_event_handler(
        move |event: ToDeviceKeyVerificationRequestEvent, client: Client| {
            let emit = for_devices.clone();
            async move {
                let flow = event.content.transaction_id.to_string();
                incoming(&client, &event.sender, &flow, emit).await;
            }
        },
    );
    let for_rooms = emit.clone();
    client.add_event_handler(move |event: OriginalSyncRoomMessageEvent, client: Client| {
        let emit = for_rooms.clone();
        async move {
            if let MessageType::VerificationRequest(_) = &event.content.msgtype {
                incoming(&client, &event.sender, event.event_id.as_str(), emit).await;
            }
        }
    });
}

async fn incoming(client: &Client, sender: &UserId, flow: &str, emit: Emit) {
    let Some(request) = client
        .encryption()
        .get_verification_request(sender, flow)
        .await
    else {
        return;
    };
    // My own requests are watched already; old ones from the history are over.
    if request.we_started() || request.is_done() || request.is_cancelled() {
        return;
    }
    watch(request, emit);
}

/// Follows a check until it is done or given up.
pub(crate) fn watch(request: VerificationRequest, emit: Emit) {
    tokio::spawn(async move {
        let report = Report {
            emit,
            user: request.other_user_id().to_string(),
            flow: request.flow_id().to_string(),
            own: request.is_self_verification(),
        };
        if tokio::time::timeout(PATIENCE, follow(&request, &report))
            .await
            .is_err()
        {
            let _ = request.cancel().await;
            report.send(VerifyStep::Cancelled(t("native.matrixVerifyTimeout")));
        }
    });
}

async fn follow(request: &VerificationRequest, report: &Report) {
    let mut changes = std::pin::pin!(request.changes());
    let mut state = request.state();
    loop {
        match state {
            VerificationRequestState::Created { .. } => report.send(VerifyStep::Waiting),
            VerificationRequestState::Requested { .. } => report.send(VerifyStep::Incoming),
            VerificationRequestState::Ready { .. } => {
                report.send(VerifyStep::Waiting);
                // Who asked begins. Some apps wait for the asked side instead,
                // so that side begins too after a moment.
                if !request.we_started() {
                    match tokio::time::timeout(THEY_BEGIN, changes.next()).await {
                        Ok(Some(next)) => {
                            state = next;
                            continue;
                        }
                        Ok(None) => return,
                        Err(_) => {}
                    }
                }
                match request.start_sas().await {
                    Ok(Some(sas)) => return emojis(sas, report).await,
                    Ok(None) => {}
                    Err(e) => {
                        report.send(VerifyStep::Cancelled(e.to_string()));
                        return;
                    }
                }
            }
            VerificationRequestState::Transitioned { verification } => match verification {
                Verification::SasV1(sas) => return emojis(sas, report).await,
                _ => {
                    let _ = request.cancel().await;
                    report.send(VerifyStep::Cancelled(t("native.matrixVerifyOtherWay")));
                    return;
                }
            },
            VerificationRequestState::Done => {
                report.send(VerifyStep::Done);
                return;
            }
            VerificationRequestState::Cancelled(info) => {
                report.send(VerifyStep::Cancelled(info.reason().to_string()));
                return;
            }
        }
        match changes.next().await {
            Some(next) => state = next,
            None => return,
        }
    }
}

async fn emojis(sas: SasVerification, report: &Report) {
    let mut changes = std::pin::pin!(sas.changes());
    let mut state = sas.state();
    loop {
        match state {
            SasState::Created { .. } | SasState::Accepted { .. } => {}
            SasState::Started { .. } => {
                if let Err(e) = sas.accept().await {
                    report.send(VerifyStep::Cancelled(e.to_string()));
                    return;
                }
            }
            SasState::KeysExchanged { emojis, decimals } => {
                let list = match emojis {
                    Some(short) => short
                        .emojis
                        .iter()
                        .map(|e| (e.symbol.to_string(), emoji_name(e.description)))
                        .collect(),
                    // An app without emojis: three numbers do the same job.
                    None => [decimals.0, decimals.1, decimals.2]
                        .iter()
                        .map(|n| (n.to_string(), String::new()))
                        .collect(),
                };
                report.send(VerifyStep::Emojis(list));
            }
            SasState::Confirmed => report.send(VerifyStep::Confirmed),
            SasState::Done { .. } => {
                report.send(VerifyStep::Done);
                return;
            }
            SasState::Cancelled(info) => {
                report.send(VerifyStep::Cancelled(info.reason().to_string()));
                return;
            }
        }
        match changes.next().await {
            Some(next) => state = next,
            None => return,
        }
    }
}

fn user_of(id: &str) -> Result<OwnedUserId, String> {
    OwnedUserId::try_from(id.trim()).map_err(|_| t("native.matrixUserInvalid"))
}

/// Asks another device of mine (no user given) or a person to compare emojis.
pub(crate) async fn start(
    client: &Client,
    user: Option<String>,
    emit: &Emit,
) -> Result<(), String> {
    let encryption = client.encryption();
    let target = match user {
        Some(user) => user_of(&user)?,
        None => client
            .user_id()
            .map(|u| u.to_owned())
            .ok_or_else(|| t("native.matrixVerifyUnavailable"))?,
    };
    let identity = encryption
        .request_user_identity(&target)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| t("native.matrixVerifyUnavailable"))?;
    let request = identity
        .request_verification()
        .await
        .map_err(|e| e.to_string())?;
    watch(request, emit.clone());
    Ok(())
}

/// Says yes to a check someone asked for.
pub(crate) async fn accept(client: &Client, user: &str, flow: &str) -> Result<(), String> {
    let user = user_of(user)?;
    let request = client
        .encryption()
        .get_verification_request(&user, flow)
        .await
        .ok_or_else(|| t("native.matrixVerifyGone"))?;
    request.accept().await.map_err(|e| e.to_string())
}

/// The emojis are the same on both screens, or they are not.
pub(crate) async fn confirm(
    client: &Client,
    user: &str,
    flow: &str,
    same: bool,
) -> Result<(), String> {
    let user = user_of(user)?;
    let sas = client
        .encryption()
        .get_verification(&user, flow)
        .await
        .and_then(|v| v.sas())
        .ok_or_else(|| t("native.matrixVerifyGone"))?;
    if same {
        sas.confirm().await.map_err(|e| e.to_string())
    } else {
        sas.mismatch().await.map_err(|e| e.to_string())
    }
}

/// Gives a check up, wherever it stands.
pub(crate) async fn cancel(client: &Client, user: &str, flow: &str) -> Result<(), String> {
    let user = user_of(user)?;
    let encryption = client.encryption();
    if let Some(sas) = encryption
        .get_verification(&user, flow)
        .await
        .and_then(|v| v.sas())
    {
        return sas.cancel().await.map_err(|e| e.to_string());
    }
    if let Some(request) = encryption.get_verification_request(&user, flow).await {
        return request.cancel().await.map_err(|e| e.to_string());
    }
    Ok(())
}
