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
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_server::net::{DnsError, NetError};
use hickory_server::proto::dnssec::rdata::DNSSECRData;
use hickory_server::proto::op::{Edns, Message, Query, ResponseCode};
use hickory_server::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_server::proto::rr::{Name, RData, Record, RecordType};
use hickory_server::resolver::recursor::RecursorError;

use crate::rate_limit::{KeyedRateLimiter, RateKey};
use crate::recursor::RecursiveResolver;

pub const MAX_CHAIN_DEPTH: usize = 16;
pub const MAX_CHAIN_RECORDS: usize = 256;
pub const CHAIN_BUILD_TIMEOUT: Duration = Duration::from_secs(5);
const CHAIN_LOOKUP_PARALLELISM: usize = 4;

type RecordKey = (Name, RecordType, RData);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainRequest {
    Omit,
    Empty,
    Full(Name),
}

#[derive(Debug, Clone)]
pub enum ChainReply {
    Omit,
    Empty,
    Records {
        option: Name,
        authorities: Vec<Record>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedChainOption;

impl ChainRequest {
    pub fn parse(
        edns: Option<&Edns>,
        dnssec_ok: bool,
        checking_disabled: bool,
    ) -> Result<Self, MalformedChainOption> {
        if !dnssec_ok || checking_disabled {
            return Ok(Self::Omit);
        }
        let Some(edns) = edns else {
            return Ok(Self::Omit);
        };
        let Some(option) = edns.option(EdnsCode::Chain) else {
            return Ok(Self::Omit);
        };
        let EdnsOption::Unknown(code, payload) = option else {
            return Ok(Self::Omit);
        };
        if *code != u16::from(EdnsCode::Chain) {
            return Ok(Self::Omit);
        }
        if payload.is_empty() {
            return Ok(Self::Empty);
        }
        let name = parse_chain_name(payload)?;
        Ok(Self::Full(name))
    }

    pub fn empty_reply(&self) -> ChainReply {
        match self {
            Self::Omit => ChainReply::Omit,
            Self::Empty | Self::Full(_) => ChainReply::Empty,
        }
    }
}

impl ChainReply {
    pub fn error_reply(&self) -> Self {
        match self {
            Self::Omit => Self::Omit,
            Self::Empty | Self::Records { .. } => Self::Empty,
        }
    }

    pub fn take_authorities(&mut self) -> Vec<Record> {
        match self {
            Self::Records { authorities, .. } => std::mem::take(authorities),
            Self::Omit | Self::Empty => Vec::new(),
        }
    }

    pub fn option_payload(&self) -> Option<Vec<u8>> {
        match self {
            Self::Omit => None,
            Self::Empty => Some(Vec::new()),
            Self::Records { option, .. } => Some(encode_chain_name(option)),
        }
    }
}

pub fn encode_chain_name(name: &Name) -> Vec<u8> {
    let mut encoded = Vec::new();
    for label in name.iter() {
        encoded.push(label.len() as u8);
        encoded.extend_from_slice(label);
    }
    encoded.push(0);
    encoded
}

fn parse_chain_name(payload: &[u8]) -> Result<Name, MalformedChainOption> {
    if payload.is_empty() {
        return Err(MalformedChainOption);
    }

    let mut labels = Vec::new();
    let mut position = 0;
    let mut wire_len = 0;
    loop {
        let Some(&label_len) = payload.get(position) else {
            return Err(MalformedChainOption);
        };
        if label_len & 0xc0 != 0 {
            return Err(MalformedChainOption);
        }
        position += 1;
        wire_len += 1;
        let label_len = usize::from(label_len);
        if label_len == 0 {
            if wire_len > 255 || position != payload.len() {
                return Err(MalformedChainOption);
            }
            break;
        }
        if label_len > 63 {
            return Err(MalformedChainOption);
        }
        let end = position
            .checked_add(label_len)
            .ok_or(MalformedChainOption)?;
        let Some(label) = payload.get(position..end) else {
            return Err(MalformedChainOption);
        };
        wire_len += label_len;
        if wire_len > 255 {
            return Err(MalformedChainOption);
        }
        labels.push(label);
        position = end;
    }

    Name::from_labels(labels).map_err(|_| MalformedChainOption)
}

#[derive(Debug)]
struct Cut {
    name: Name,
    ns: Vec<Record>,
}

enum Lookup {
    Answer(Message),
    Negative {
        authorities: Vec<Record>,
        nx_domain: bool,
    },
}

pub async fn build_chain(
    resolver: &dyn RecursiveResolver,
    qname: &Name,
    closest: &Name,
    rate_limiter: Arc<KeyedRateLimiter>,
    rate_key: RateKey,
    deadline: Instant,
    original_authorities: &[Record],
) -> ChainReply {
    if !qname.is_fqdn() || !closest.is_fqdn() || !closest.zone_of(qname) {
        return ChainReply::Empty;
    }

    let qname_labels = qname.iter().count();
    let closest_labels = closest.iter().count();
    if qname_labels <= closest_labels {
        return ChainReply::Empty;
    }
    if qname_labels - closest_labels > MAX_CHAIN_DEPTH {
        return ChainReply::Empty;
    }

    let mut seen: HashSet<RecordKey> = original_authorities.iter().map(record_key).collect();
    let mut cuts = Vec::new();

    let suffix_targets: Vec<Name> = ((closest_labels + 1)..=qname_labels)
        .map(|labels| qname.trim_to(labels))
        .collect();
    'ns_phase: for chunk in suffix_targets.chunks(CHAIN_LOOKUP_PARALLELISM) {
        let targets: Vec<(Name, RecordType)> = chunk
            .iter()
            .map(|suffix| (suffix.clone(), RecordType::NS))
            .collect();
        let results = lookup_many(resolver, &targets, &rate_limiter, &rate_key, deadline).await;
        for (suffix, lookup_result) in chunk.iter().zip(results) {
            let Some(lookup_result) = lookup_result else {
                return ChainReply::Empty;
            };

            match lookup_result {
                Lookup::Answer(message) => {
                    let ns = collect_rrset(&message.answers, suffix, RecordType::NS);
                    if ns.is_empty() {
                        continue;
                    }
                    let mut ns_records = ns;
                    ns_records.extend(collect_rrsigs(&message.answers, suffix, RecordType::NS));
                    cuts.push(Cut {
                        name: suffix.clone(),
                        ns: ns_records,
                    });
                }
                Lookup::Negative {
                    nx_domain: true, ..
                } => break 'ns_phase,
                Lookup::Negative {
                    nx_domain: false, ..
                } => {}
            }
        }
    }

    if cuts.is_empty() {
        return ChainReply::Empty;
    }

    let ds_targets: Vec<(Name, RecordType)> = cuts
        .iter()
        .map(|cut| (cut.name.clone(), RecordType::DS))
        .collect();
    let ds_results = lookup_many(resolver, &ds_targets, &rate_limiter, &rate_key, deadline).await;
    let mut ds_outcomes: Vec<(bool, Vec<Record>)> = Vec::with_capacity(cuts.len());
    for (cut, lookup_result) in cuts.iter().zip(ds_results) {
        let Some(lookup_result) = lookup_result else {
            return ChainReply::Empty;
        };

        let outcome = match lookup_result {
            Lookup::Answer(message) => {
                let ds = collect_rrset(&message.answers, &cut.name, RecordType::DS);
                if ds.is_empty() {
                    let proofs = collect_negative_proofs(&message.authorities);
                    if !has_negative_proof(&proofs) {
                        return ChainReply::Empty;
                    }
                    (false, proofs)
                } else {
                    let signatures = collect_rrsigs(&message.answers, &cut.name, RecordType::DS);
                    if signatures.is_empty()
                        || !ds.iter().all(|record| record.proof.is_secure())
                        || !signatures.iter().all(|record| record.proof.is_secure())
                    {
                        return ChainReply::Empty;
                    }
                    let mut records = ds;
                    records.extend(signatures);
                    (true, records)
                }
            }
            Lookup::Negative {
                authorities,
                nx_domain: false,
            } => {
                let proofs = collect_negative_proofs(&authorities);
                if !has_negative_proof(&proofs) {
                    return ChainReply::Empty;
                }
                (false, proofs)
            }
            Lookup::Negative {
                nx_domain: true, ..
            } => return ChainReply::Empty,
        };

        ds_outcomes.push(outcome);
    }

    let dnskey_targets: Vec<(Name, RecordType)> = cuts
        .iter()
        .zip(&ds_outcomes)
        .filter(|(_, (secure, _))| *secure)
        .map(|(cut, _)| (cut.name.clone(), RecordType::DNSKEY))
        .collect();
    let mut dnskey_results = lookup_many(
        resolver,
        &dnskey_targets,
        &rate_limiter,
        &rate_key,
        deadline,
    )
    .await
    .into_iter();

    let mut records = Vec::new();
    for (cut, (secure, ds_records)) in cuts.iter().zip(ds_outcomes) {
        if !add_records(&mut records, &mut seen, ds_records) {
            return ChainReply::Empty;
        }

        if secure {
            let Some(lookup_result) = dnskey_results
                .next()
                .expect("one DNSKEY result per secure cut")
            else {
                return ChainReply::Empty;
            };
            let Lookup::Answer(message) = lookup_result else {
                return ChainReply::Empty;
            };
            let keys = collect_rrset(&message.answers, &cut.name, RecordType::DNSKEY);
            let signatures = collect_rrsigs(&message.answers, &cut.name, RecordType::DNSKEY);
            if keys.is_empty() || signatures.is_empty() {
                return ChainReply::Empty;
            }
            let mut key_records = keys;
            key_records.extend(signatures);
            if !add_records(&mut records, &mut seen, key_records) {
                return ChainReply::Empty;
            }
            if !has_rrsig(&cut.ns, RecordType::NS) {
                return ChainReply::Empty;
            }
            if !add_records(&mut records, &mut seen, cut.ns.clone()) {
                return ChainReply::Empty;
            }
        } else {
            let ns: Vec<Record> = cut
                .ns
                .iter()
                .filter(|record| record.record_type() == RecordType::NS)
                .cloned()
                .collect();
            if ns.is_empty() {
                return ChainReply::Empty;
            }
            if !add_records(&mut records, &mut seen, ns) {
                return ChainReply::Empty;
            }
        }
    }

    ChainReply::Records {
        option: cuts.last().expect("cuts is not empty").name.clone(),
        authorities: records,
    }
}

async fn lookup(
    resolver: &dyn RecursiveResolver,
    name: &Name,
    record_type: RecordType,
    rate_limiter: &KeyedRateLimiter,
    rate_key: &RateKey,
    deadline: Instant,
) -> Option<Lookup> {
    if rate_limiter.check_key(rate_key).is_err() {
        return None;
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return None;
    }

    let query = Query::query(name.clone(), record_type);
    match tokio::time::timeout(remaining, resolver.resolve_uncached(query, true)).await {
        Ok(Ok(message)) => lookup_from_message(message),
        Ok(Err(error)) => lookup_from_error(error),
        Err(_) => None,
    }
}

async fn lookup_many(
    resolver: &dyn RecursiveResolver,
    targets: &[(Name, RecordType)],
    rate_limiter: &KeyedRateLimiter,
    rate_key: &RateKey,
    deadline: Instant,
) -> Vec<Option<Lookup>> {
    let mut results = Vec::with_capacity(targets.len());
    for chunk in targets.chunks(CHAIN_LOOKUP_PARALLELISM) {
        let futures = chunk.iter().map(|(name, record_type)| {
            lookup(
                resolver,
                name,
                *record_type,
                rate_limiter,
                rate_key,
                deadline,
            )
        });
        results.extend(futures_util::future::join_all(futures).await);
    }
    results
}

fn lookup_from_message(message: Message) -> Option<Lookup> {
    match message.metadata.response_code {
        ResponseCode::NoError => Some(Lookup::Answer(message)),
        ResponseCode::NXDomain => Some(Lookup::Negative {
            authorities: message.authorities,
            nx_domain: true,
        }),
        _ => None,
    }
}

fn lookup_from_error(error: RecursorError) -> Option<Lookup> {
    match error {
        RecursorError::Negative(data) => Some(Lookup::Negative {
            authorities: data
                .authorities
                .as_deref()
                .map(<[Record]>::to_vec)
                .unwrap_or_default(),
            nx_domain: data.is_nx_domain(),
        }),
        RecursorError::Net(NetError::Dns(DnsError::NoRecordsFound(records))) => {
            Some(Lookup::Negative {
                authorities: records
                    .authorities
                    .as_deref()
                    .map(<[Record]>::to_vec)
                    .unwrap_or_default(),
                nx_domain: records.response_code == ResponseCode::NXDomain,
            })
        }
        _ => None,
    }
}

fn record_key(record: &Record) -> RecordKey {
    (
        record.name.clone(),
        record.record_type(),
        record.data.clone(),
    )
}

fn collect_rrset(records: &[Record], owner: &Name, record_type: RecordType) -> Vec<Record> {
    records
        .iter()
        .filter(|record| record.name == *owner && record.record_type() == record_type)
        .cloned()
        .collect()
}

fn collect_rrsigs(records: &[Record], owner: &Name, covered: RecordType) -> Vec<Record> {
    records
        .iter()
        .filter(|record| record.name == *owner && rrsig_covers(record, covered))
        .cloned()
        .collect()
}

fn rrsig_covers(record: &Record, covered: RecordType) -> bool {
    matches!(
        &record.data,
        RData::DNSSEC(DNSSECRData::RRSIG(signature)) if signature.input().type_covered == covered
    )
}

fn has_rrsig(records: &[Record], covered: RecordType) -> bool {
    records.iter().any(|record| rrsig_covers(record, covered))
}

fn collect_negative_proofs(records: &[Record]) -> Vec<Record> {
    records
        .iter()
        .filter(|record| record.proof.is_secure())
        .filter(|record| match record.record_type() {
            RecordType::NSEC | RecordType::NSEC3 => true,
            RecordType::RRSIG => {
                rrsig_covers(record, RecordType::NSEC) || rrsig_covers(record, RecordType::NSEC3)
            }
            _ => false,
        })
        .cloned()
        .collect()
}

fn has_negative_proof(records: &[Record]) -> bool {
    let has_nsec = records
        .iter()
        .any(|record| matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3));
    let has_rrsig = records
        .iter()
        .any(|record| record.record_type() == RecordType::RRSIG);
    has_nsec && has_rrsig
}

fn add_records(
    target: &mut Vec<Record>,
    seen: &mut HashSet<RecordKey>,
    records: impl IntoIterator<Item = Record>,
) -> bool {
    for record in records {
        if record.proof.is_bogus() {
            return false;
        }
        if seen.insert(record_key(&record)) {
            target.push(record);
        }
        if target.len() > MAX_CHAIN_RECORDS {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain_edns(payload: Vec<u8>) -> Edns {
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.options_mut()
            .insert(EdnsOption::Unknown(EdnsCode::Chain.into(), payload));
        edns
    }

    #[test]
    fn parses_root_and_ordinary_names() {
        assert_eq!(parse_chain_name(&[0]).unwrap(), Name::root());
        assert_eq!(
            parse_chain_name(&[3, b'c', b'o', b'm', 0]).unwrap(),
            Name::from_ascii("com.").unwrap()
        );
    }

    #[test]
    fn rejects_malformed_chain_names() {
        assert!(parse_chain_name(&[]).is_err());
        assert!(parse_chain_name(&[0xc0, 0x00]).is_err());
        assert!(parse_chain_name(&[0x40, 0]).is_err());
        assert!(parse_chain_name(&[3, b'c', b'o']).is_err());
        assert!(parse_chain_name(&[3, b'c', b'o', b'm']).is_err());
        assert!(parse_chain_name(&[0, 0]).is_err());
        assert!(parse_chain_name(&[64]).is_err());
    }

    #[test]
    fn rejects_names_longer_than_wire_limit() {
        let mut payload = Vec::new();
        for _ in 0..4 {
            payload.push(63);
            payload.extend(std::iter::repeat_n(b'a', 63));
        }
        payload.push(0);
        assert!(payload.len() > 255);
        assert!(parse_chain_name(&payload).is_err());
    }

    #[test]
    fn encodes_names_without_compression() {
        assert_eq!(encode_chain_name(&Name::root()), vec![0]);
        assert_eq!(
            encode_chain_name(&Name::from_ascii("com.").unwrap()),
            vec![3, b'c', b'o', b'm', 0]
        );
    }

    #[test]
    fn classifies_chain_requests() {
        assert_eq!(
            ChainRequest::parse(None, true, false).unwrap(),
            ChainRequest::Omit
        );

        let mut edns = Edns::new();
        edns.set_version(0);
        assert_eq!(
            ChainRequest::parse(Some(&edns), true, false).unwrap(),
            ChainRequest::Omit
        );
        assert_eq!(
            ChainRequest::parse(Some(&chain_edns(Vec::new())), true, false).unwrap(),
            ChainRequest::Empty
        );
        assert_eq!(
            ChainRequest::parse(Some(&chain_edns(vec![3, b'c', b'o', b'm', 0])), true, false)
                .unwrap(),
            ChainRequest::Full(Name::from_ascii("com.").unwrap())
        );
    }

    #[test]
    fn ignores_chain_without_do_or_with_cd() {
        let malformed = chain_edns(vec![0xc0, 0x00]);
        assert_eq!(
            ChainRequest::parse(Some(&malformed), false, false).unwrap(),
            ChainRequest::Omit
        );
        assert_eq!(
            ChainRequest::parse(Some(&malformed), true, true).unwrap(),
            ChainRequest::Omit
        );
        assert!(ChainRequest::parse(Some(&malformed), true, false).is_err());
    }

    #[test]
    fn deduplicates_records_and_enforces_the_record_cap() {
        let owner = Name::from_ascii("example.com.").unwrap();
        let record = || {
            Record::from_rdata(
                owner.clone(),
                60,
                RData::A(hickory_server::proto::rr::rdata::A::new(192, 0, 2, 1)),
            )
        };

        let mut records = Vec::new();
        let mut seen = HashSet::new();
        assert!(add_records(&mut records, &mut seen, vec![record()]));
        assert!(add_records(&mut records, &mut seen, vec![record()]));
        assert_eq!(records.len(), 1);

        let mut records = Vec::new();
        let mut seen = HashSet::new();
        let mut unique = Vec::new();
        for index in 0..=MAX_CHAIN_RECORDS {
            unique.push(Record::from_rdata(
                Name::from_ascii(format!("r{index}.example.com.")).unwrap(),
                60,
                RData::A(hickory_server::proto::rr::rdata::A::new(192, 0, 2, 1)),
            ));
        }
        assert!(!add_records(&mut records, &mut seen, unique));
    }

    #[test]
    fn reply_helpers_handle_synthetic_responses() {
        assert!(matches!(ChainReply::Omit.error_reply(), ChainReply::Omit));
        assert!(matches!(ChainReply::Empty.error_reply(), ChainReply::Empty));

        let mut reply = ChainReply::Records {
            option: Name::from_ascii("example.com.").unwrap(),
            authorities: vec![Record::from_rdata(
                Name::from_ascii("example.com.").unwrap(),
                60,
                RData::A(hickory_server::proto::rr::rdata::A::new(192, 0, 2, 1)),
            )],
        };
        assert_eq!(
            reply.option_payload().unwrap(),
            encode_chain_name(&Name::from_ascii("example.com.").unwrap())
        );
        assert_eq!(reply.take_authorities().len(), 1);
        assert!(reply.take_authorities().is_empty());
        assert!(matches!(reply.error_reply(), ChainReply::Empty));
    }
}
