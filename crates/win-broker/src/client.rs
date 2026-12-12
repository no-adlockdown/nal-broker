use crate::wire::ResponseAction;
use crate::{
    wire::v2::{BrokerRequest, BrokerResponse, RequestOperation},
    SCHEMA_VERSION,
};
use anyhow::{bail, ensure, Result};
use std::{ffi::OsStr, path::Path, time::Duration};
use uuid::Uuid;
use win_ipc::{Frame, PipeClient};

pub fn request(operation: RequestOperation, path: String) -> BrokerRequest {
    BrokerRequest {
        version: SCHEMA_VERSION,
        request_id: Uuid::new_v4().as_bytes().to_vec(),
        operation: operation as i32,
        path,
        ..Default::default()
    }
}

pub fn absolute(path: &OsStr) -> Result<String> {
    let path = std::path::absolute(Path::new(path))?.into_os_string();
    path.into_string()
        .map_err(|_| anyhow::anyhow!("path must be Unicode"))
}

pub fn exchange(request: &BrokerRequest, deadline: Duration) -> Result<BrokerResponse> {
    let frame = Frame::protobuf(request)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let response = runtime
        .block_on(PipeClient::broker().exchange(&frame, deadline))?
        .decode_protobuf::<BrokerResponse>()?;
    ensure!(
        response.version == SCHEMA_VERSION && response.request_id == request.request_id,
        "broker reply did not match this request"
    );
    Ok(response)
}

pub fn call(request: &BrokerRequest, deadline: Duration) -> Result<BrokerResponse> {
    let response = exchange(request, deadline)?;
    if response.action == ResponseAction::Deny as i32 {
        bail!("{}", response.reason);
    }
    Ok(response)
}
