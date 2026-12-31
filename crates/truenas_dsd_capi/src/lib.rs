// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The C library over [`truenas_dsd_client`], which is installed as `libtruenas_dsd_client.so.0`. Its header
//! is written from this crate's source and documents it.

mod answer;
mod calls;

pub use answer::{dsd_domain, dsd_domains, dsd_gids, dsd_group, dsd_groups, dsd_user, dsd_users};
pub use calls::{
    dsd_client, dsd_client_error, dsd_client_free, dsd_client_new, dsd_domains_all, dsd_domains_free,
    dsd_gids_free, dsd_group_by_gid, dsd_group_by_name, dsd_group_by_sid, dsd_group_by_uuid, dsd_groups_free,
    dsd_groups_page, dsd_user_by_name, dsd_user_by_sid, dsd_user_by_uid, dsd_user_by_uuid,
    dsd_user_gids_by_name, dsd_user_gids_by_sid, dsd_user_gids_by_uid, dsd_user_gids_by_uuid, dsd_users_free,
    dsd_users_page,
};
