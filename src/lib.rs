// echoic, a recursive DNS resolver.
// Copyright (C) IRQL_NOT_LESS_OR_EQUAL
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
pub mod chain;
pub mod cli;
pub mod config;
pub mod dnssec;
pub mod doh;
pub mod dot;
pub mod error;
pub mod listeners;
pub mod metrics;
pub mod net;
pub mod persistent_cache;
pub mod query;
pub mod rate_limit;
pub mod recursor;
pub mod rpz;
pub mod server;
pub mod stats;
pub mod tls;
pub mod web;

mod upstream;
