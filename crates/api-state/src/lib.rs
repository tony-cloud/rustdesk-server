// Copyright (c) 2024 Ronan LE MEILLAT for SCTG Development
//
// This file is part of the SCTGDesk project.
//
// SCTGDesk is free software: you can redistribute it and/or modify
// it under the terms of the Affero General Public License version 3 as
// published by the Free Software Foundation.
//
// SCTGDesk is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// Affero General Public License for more details.
//
// You should have received a copy of the Affero General Public License
// along with SCTGDesk. If not, see <https://www.gnu.org/licenses/agpl-3.0.html>.
mod api_keys;
mod audit;
mod bearer;
pub mod branding;
mod dashboard;
mod database;
pub mod ip_geo;
mod password;
mod profile;
mod state;
mod tenant;

pub use utils::{SessionId, UserId};

pub use bearer::{
    AuthenticatedAdmin, AuthenticatedTenantAdmin, AuthenticatedUser, AuthenticatedUserInfo,
};
pub use ip_geo::{IpGeoDetails, IpGeoRecord, IpLocateSettingsStatus, IP_GEO_CACHE_TTL_SECS};
pub use password::UserPasswordInfo;
pub use profile::ProfileError;
pub use state::{ApiState, OidcPollOutcome};
pub use tenant::{is_peer_online, DEFAULT_TEAM_GUID_BYTES, PEER_ONLINE_WINDOW_SECS};

pub mod policy;
pub mod types;

pub mod switch_grant;
