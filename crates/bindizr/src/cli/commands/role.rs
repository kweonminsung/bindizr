use bindizr_core::model::role_grant::RoleGrantId;
use bindizr_core::outln;
use bindizr_service::types::{
    CreateRoleGrantRequest, CreateRoleRequest, MessageResponse, PageRequest, PaginatedResponse,
    RoleGrantResponse, RoleResponse, SingleRoleGrantResponse, SingleRoleResponse,
};
use clap::Subcommand;

use crate::cli::error::CliError;
use crate::cli::output;
use crate::cli::output::{OutputFormat, RoleGrantRow, RoleRow};
use crate::socket::client;
use crate::socket::types::DaemonCommand;

/// Subcommands for managing roles and their grants.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum RoleCommand {
    /// Create a role holding no grants yet
    #[command(after_help = "\
Examples:
  bindizr role create external-dns-prod --description 'ExternalDNS in the prod clusters'
  bindizr role grant external-dns-prod --zone example.com \\
    --actions record:read,record:create,record:update,record:delete \\
    --pattern '*.apps' --types A,AAAA,CNAME,TXT
  bindizr token create cluster-a --role external-dns-prod")]
    Create {
        /// Unique name (letters, digits, '.', '_', '-'); how other commands refer to it
        #[arg(value_name = "ROLE_NAME")]
        name: String,
        /// Description of the role
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// List all roles
    #[command(alias = "ls")]
    List {
        /// Maximum number of roles to return
        #[arg(long)]
        limit: Option<u32>,
        /// Number of roles to skip
        #[arg(long)]
        offset: Option<u64>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Show one role
    Get {
        /// Name of the role
        #[arg(value_name = "ROLE_NAME")]
        name: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Delete a role and its grants (refused while a token or key holds it)
    #[command(alias = "rm")]
    Delete {
        /// Name of the role
        #[arg(value_name = "ROLE_NAME")]
        name: String,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Grant a role actions in one zone, or in all zones without --zone
    #[command(after_help = "\
Examples:
  bindizr role grant dns-admins --actions zone:read,zone:update,record:read
  bindizr role grant secondaries --actions zone:transfer
  bindizr role grant acme --zone example.com --actions record:create,record:delete \\
    --pattern '_acme-challenge' --types TXT

Actions:
  zone:read         read a zone's status and version history
  zone:create       create zones, and with zone:update rename one (all zones only)
  zone:update       change zone settings (including nsupdate SOA) and send NOTIFY; with unnarrowed
                    record:read, record:create and record:delete, roll back a version
  zone:delete       delete zones
  zone:transfer     answer a TSIG-signed AXFR/IXFR (TSIG keys only)
  record:read       list and read records; with no --pattern or --types, also
                    export the zone and read its versions and diffs
  record:create     add records, including by import, nsupdate and ExternalDNS
  record:update     change a record in place; without record:read on it, every
                    field must be given; also needed when nsupdate changes existing records' TTL
  record:delete     delete records, including by nsupdate and ExternalDNS; also needed for
                    nsupdate CNAME, DNAME, or matching WKS replacement
  dnssec:read       read DNSSEC status and check the parent DS; in all zones,
                    also read signing policies
  dnssec:manage     set parent nameservers, enable, disable and re-sign, manage keys and rollovers
                    a grant in all zones also permits changing signing policies
  secondary:read    list and read secondaries (all zones only)
  secondary:manage  register, change, check and remove secondaries (all zones only)
  access:manage     manage roles, API tokens and TSIG keys (all zones only);
                    equivalent to admin, since its holder can grant itself anything
  log:read          read the activity, access, transfer and sync logs and operation catalog (all zones only)

--pattern and --types narrow the record:* actions only. A grant permits its
actions together; a role permits what any one of its grants does.")]
    Grant {
        /// Name of the role
        #[arg(value_name = "ROLE_NAME")]
        name: String,
        /// Zone the grant covers (default: all zones, including later ones)
        #[arg(long, value_name = "ZONE_NAME")]
        zone: Option<String>,
        /// Comma-separated actions the grant permits
        #[arg(long, value_name = "ACTIONS", value_delimiter = ',', required = true)]
        actions: Vec<String>,
        /// Record name pattern: '*' (any), '@' (apex), '*.sub', or an exact relative name (default: '*')
        #[arg(long, value_name = "PATTERN")]
        pattern: Option<String>,
        /// Record types: '*' or a comma-separated list, e.g. 'A,AAAA,TXT' (default: '*')
        #[arg(long, value_name = "TYPES")]
        types: Option<String>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// List a role's grants
    Grants {
        /// Name of the role
        #[arg(value_name = "ROLE_NAME")]
        name: String,
        /// Maximum number of grants to return
        #[arg(long)]
        limit: Option<u32>,
        /// Number of grants to skip
        #[arg(long)]
        offset: Option<u64>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
    /// Revoke one of a role's grants by ID (see `role grants`)
    Revoke {
        /// Name of the role
        #[arg(value_name = "ROLE_NAME")]
        name: String,
        /// ID of the grant to revoke
        #[arg(value_name = "GRANT_ID")]
        id: i32,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,
    },
}

/// Handle the `role` subcommand by dispatching to the daemon over the socket.
pub(crate) async fn handle_command(subcommand: RoleCommand) -> Result<(), CliError> {
    match subcommand {
        RoleCommand::Create {
            name,
            description,
            output,
        } => {
            let response = client::send_command::<SingleRoleResponse>(DaemonCommand::CreateRole(
                CreateRoleRequest { name, description },
            ))
            .await?;
            output::print_response(&response.data, output, |response| {
                vec![RoleRow::from(&response.role)]
            })?;
        }
        RoleCommand::List {
            limit,
            offset,
            output,
        } => {
            let response = client::send_command::<PaginatedResponse<RoleResponse>>(
                DaemonCommand::ListRoles(PageRequest { limit, offset }),
            )
            .await?;
            output::print_page(&response.data, output, |role| RoleRow::from(role))?;
        }
        RoleCommand::Get { name, output } => {
            let response =
                client::send_command::<SingleRoleResponse>(DaemonCommand::GetRole { name }).await?;
            output::print_response(&response.data, output, |response| {
                vec![RoleRow::from(&response.role)]
            })?;
        }
        RoleCommand::Delete { name, output } => {
            let response =
                client::send_command::<MessageResponse>(DaemonCommand::DeleteRole { name }).await?;

            if output == OutputFormat::Table {
                outln!("{}", response.message);
            } else {
                output::print_payload(&response.data, output)?;
            }
        }
        RoleCommand::Grant {
            name,
            zone: zone_name,
            actions,
            pattern,
            types,
            output,
        } => {
            let response =
                client::send_command::<SingleRoleGrantResponse>(DaemonCommand::CreateRoleGrant {
                    role_name: name,
                    request: CreateRoleGrantRequest {
                        zone_name,
                        actions,
                        record_name_pattern: pattern,
                        record_types: types,
                    },
                })
                .await?;
            output::print_response(&response.data, output, |response| {
                vec![RoleGrantRow::from(&response.role_grant)]
            })?;
        }
        RoleCommand::Grants {
            name,
            limit,
            offset,
            output,
        } => {
            let response = client::send_command::<PaginatedResponse<RoleGrantResponse>>(
                DaemonCommand::ListRoleGrants {
                    role_name: name,
                    page: PageRequest { limit, offset },
                },
            )
            .await?;
            output::print_page(&response.data, output, |grant| RoleGrantRow::from(grant))?;
        }
        RoleCommand::Revoke {
            name,
            id: grant_id,
            output,
        } => {
            let response =
                client::send_command::<MessageResponse>(DaemonCommand::DeleteRoleGrant {
                    role_name: name,
                    id: RoleGrantId::from(grant_id),
                })
                .await?;

            if output == OutputFormat::Table {
                outln!("{}", response.message);
            } else {
                output::print_payload(&response.data, output)?;
            }
        }
    }

    Ok(())
}
