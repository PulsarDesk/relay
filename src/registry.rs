//! The relay's two live tables: registered devices and rendezvous sessions. Both keep a second
//! index next to the map, so counting a source's devices and finding a device's sessions never
//! walks the whole table on the single-task event loop. Reads go through `Deref`; every change
//! goes through the methods here, which keep the indexes in step.

use std::net::IpAddr;
use std::ops::Deref;

use ahash::{AHashMap, AHashSet};
use pulsar_proto::{DeviceId, SessionId};
use tokio::time::{Duration, Instant};

use crate::limits::{source_net, wide_net};
use crate::{Device, Session, DEVICE_TTL};

/// Default for [`crate::Relay::with_max_devices_per_source`]. Far above what one household,
/// office or carrier-grade NAT address has online at once.
pub const DEFAULT_MAX_DEVICES_PER_SOURCE: usize = 1024;
/// A source at its cap frees the entries of devices silent for this long (they missed a
/// heartbeat; a live one simply registers again), so devices that keep in touch win.
const STALE_DEVICE: Duration = Duration::from_secs(DEVICE_TTL.as_secs() * 2 / 3);
/// A full source is searched for stale devices at most this often.
const STALE_SCAN_EVERY: Duration = Duration::from_secs(1);

/// Sessions one device may have opened at once. A client uses one per tab or pane; the rest of
/// the room is for attempts that failed and wait for their TTL.
pub const MAX_SESSIONS_PER_DEVICE: usize = 64;
/// The per-device cap while more than half of [`MAX_SESSIONS`] is in use.
pub const MAX_SESSIONS_PER_DEVICE_BUSY: usize = 8;
/// Sessions the devices of one source network ([`wide_net`]) may have opened while more than
/// half of [`MAX_SESSIONS`] is in use, so that one network cannot fill the table and keep
/// everybody else out. An operator who raises the devices per source raises this with it.
pub const MAX_SESSIONS_PER_SOURCE_BUSY: usize = 1024;
/// Sessions of all devices together.
pub const MAX_SESSIONS: usize = 100_000;
/// A device at its cap replaces its own oldest session once it was silent this long. Longer
/// than two of the 30 s keepalives that direct sessions send over the relay.
const IDLE_SESSION: Duration = Duration::from_secs(65);

#[derive(Default)]
struct Source {
	ids: AHashSet<DeviceId>,
	scanned: Option<Instant>,
}

/// Registered devices by ID, counted per source network. Devices with and without a proof of
/// key possession are counted apart: only the proof shows that the source address is real.
pub(crate) struct Devices {
	map: AHashMap<DeviceId, Device>,
	sources: AHashMap<(IpAddr, bool), Source>,
	/// 0 = unlimited.
	pub(crate) max_per_source: usize,
}

impl Default for Devices {
	fn default() -> Self {
		Self {
			map: AHashMap::new(),
			sources: AHashMap::new(),
			max_per_source: DEFAULT_MAX_DEVICES_PER_SOURCE,
		}
	}
}

impl Deref for Devices {
	type Target = AHashMap<DeviceId, Device>;
	fn deref(&self) -> &Self::Target {
		&self.map
	}
}

impl Devices {
	#[cfg(test)]
	pub(crate) fn indexes_are_empty(&self) -> bool {
		self.sources.is_empty()
	}

	pub(crate) fn get_mut(&mut self, id: &DeviceId) -> Option<&mut Device> {
		self.map.get_mut(id)
	}

	/// May a device register from `ip`? `online` is the ID it holds right now, if any: a
	/// device that already counts for this source always may.
	pub(crate) fn admit(
		&mut self,
		online: Option<DeviceId>,
		ip: IpAddr,
		proven: bool,
		now: Instant,
	) -> bool {
		if self.max_per_source == 0 {
			return true;
		}
		let Some(src) = self.sources.get_mut(&(source_net(ip), proven)) else {
			return true;
		};
		if src.ids.len() < self.max_per_source || online.is_some_and(|id| src.ids.contains(&id)) {
			return true;
		}
		if src
			.scanned
			.is_some_and(|t| now.saturating_duration_since(t) < STALE_SCAN_EVERY)
		{
			return false;
		}
		src.scanned = Some(now);
		let map = &mut self.map;
		src.ids.retain(|id| {
			let live = map
				.get(id)
				.is_some_and(|d| now.saturating_duration_since(d.last_seen) < STALE_DEVICE);
			if !live {
				map.remove(id);
			}
			live
		});
		src.ids.len() < self.max_per_source
	}

	/// Add or replace a device. It counts for the source it registered from until it registers
	/// again, wherever its address moves meanwhile.
	pub(crate) fn insert(&mut self, id: DeviceId, dev: Device) {
		let key = (dev.source, dev.proven);
		self.remove(&id);
		self.sources.entry(key).or_default().ids.insert(id);
		self.map.insert(id, dev);
	}

	pub(crate) fn remove(&mut self, id: &DeviceId) {
		if let Some(d) = self.map.remove(id) {
			Self::uncount(&mut self.sources, id, &d);
		}
	}

	pub(crate) fn retain(&mut self, mut keep: impl FnMut(&Device) -> bool) {
		let sources = &mut self.sources;
		self.map.retain(|id, d| {
			let k = keep(d);
			if !k {
				Self::uncount(sources, id, d);
			}
			k
		});
	}

	fn uncount(sources: &mut AHashMap<(IpAddr, bool), Source>, id: &DeviceId, d: &Device) {
		let key = (d.source, d.proven);
		if let Some(s) = sources.get_mut(&key) {
			s.ids.remove(id);
			if s.ids.is_empty() {
				sources.remove(&key);
			}
		}
	}
}

/// The sessions one device is a member of.
#[derive(Default)]
struct Member {
	/// As the requester. Only these count for the per-device cap: nobody can use up another
	/// device's room by connecting to it.
	opened: AHashSet<SessionId>,
	/// As the target.
	received: AHashSet<SessionId>,
}

/// Rendezvous sessions by ID, indexed by both members and counted per requester network.
#[derive(Default)]
pub(crate) struct Sessions {
	map: AHashMap<SessionId, Session>,
	members: AHashMap<DeviceId, Member>,
	sources: AHashMap<IpAddr, usize>,
}

impl Deref for Sessions {
	type Target = AHashMap<SessionId, Session>;
	fn deref(&self) -> &Self::Target {
		&self.map
	}
}

impl Sessions {
	#[cfg(test)]
	pub(crate) fn indexes_are_empty(&self) -> bool {
		self.members.is_empty() && self.sources.is_empty()
	}

	pub(crate) fn get_mut(&mut self, sid: &SessionId) -> Option<&mut Session> {
		self.map.get_mut(sid)
	}

	/// Is there room for one more session opened by `id`, which registered from `source`? At a
	/// cap, the device's own idle sessions make room, oldest first. `max_devices`: the devices
	/// allowed per source (0 = unlimited, then sources are not limited here either).
	pub(crate) fn make_room(
		&mut self,
		id: DeviceId,
		source: IpAddr,
		max_devices: usize,
		now: Instant,
	) -> bool {
		let per_source = match max_devices {
			0 => usize::MAX,
			n => n.max(MAX_SESSIONS_PER_SOURCE_BUSY),
		};
		self.make_room_within(id, source, now, per_source, MAX_SESSIONS)
	}

	fn make_room_within(
		&mut self,
		id: DeviceId,
		source: IpAddr,
		now: Instant,
		per_source: usize,
		max_total: usize,
	) -> bool {
		let (cap, source_cap) = if self.map.len() >= max_total / 2 {
			(MAX_SESSIONS_PER_DEVICE_BUSY, per_source)
		} else {
			(MAX_SESSIONS_PER_DEVICE, usize::MAX)
		};
		let opened = self.members.get(&id).map_or(0, |m| m.opened.len());
		let from_source = self.sources.get(&wide_net(source)).copied().unwrap_or(0);
		if opened < cap && from_source < source_cap && self.map.len() < max_total {
			return true;
		}
		let mut idle: Vec<(Instant, SessionId)> = self
			.members
			.get(&id)
			.into_iter()
			.flat_map(|m| &m.opened)
			.filter_map(|sid| Some((self.map.get(sid)?.last_seen, *sid)))
			.filter(|(seen, _)| now.saturating_duration_since(*seen) >= IDLE_SESSION)
			.collect();
		idle.sort_unstable();
		// How many must go so that one more fits under every cap.
		let excess = (opened + 1)
			.saturating_sub(cap)
			.max((from_source + 1).saturating_sub(source_cap))
			.max((self.map.len() + 1).saturating_sub(max_total));
		if idle.len() < excess {
			return false;
		}
		for (_, sid) in idle.into_iter().take(excess) {
			self.remove(sid);
		}
		true
	}

	/// Add or replace a session.
	pub(crate) fn insert(&mut self, sid: SessionId, s: Session) {
		self.remove(sid);
		self.members
			.entry(s.requester)
			.or_default()
			.opened
			.insert(sid);
		self.members
			.entry(s.target)
			.or_default()
			.received
			.insert(sid);
		*self.sources.entry(wide_net(s.source)).or_default() += 1;
		self.map.insert(sid, s);
	}

	pub(crate) fn remove(&mut self, sid: SessionId) {
		if let Some(s) = self.map.remove(&sid) {
			Self::unlink(&mut self.members, &mut self.sources, sid, &s);
		}
	}

	/// Drop every session `id` is a member of.
	pub(crate) fn remove_device(&mut self, id: DeviceId) {
		if let Some(m) = self.members.remove(&id) {
			for sid in m.opened.into_iter().chain(m.received) {
				self.remove(sid);
			}
		}
	}

	/// Run `f` on every session `id` is a member of.
	pub(crate) fn for_device(&mut self, id: DeviceId, mut f: impl FnMut(&mut Session)) {
		if let Some(m) = self.members.get(&id) {
			for sid in m.opened.iter().chain(&m.received) {
				if let Some(s) = self.map.get_mut(sid) {
					f(s);
				}
			}
		}
	}

	pub(crate) fn retain(&mut self, mut keep: impl FnMut(&Session) -> bool) {
		let (members, sources) = (&mut self.members, &mut self.sources);
		self.map.retain(|sid, s| {
			let k = keep(s);
			if !k {
				Self::unlink(members, sources, *sid, s);
			}
			k
		});
	}

	fn unlink(
		members: &mut AHashMap<DeviceId, Member>,
		sources: &mut AHashMap<IpAddr, usize>,
		sid: SessionId,
		s: &Session,
	) {
		let net = wide_net(s.source);
		if let Some(n) = sources.get_mut(&net) {
			*n -= 1;
			if *n == 0 {
				sources.remove(&net);
			}
		}
		for id in [s.requester, s.target] {
			if let Some(m) = members.get_mut(&id) {
				if id == s.requester {
					m.opened.remove(&sid);
				}
				if id == s.target {
					m.received.remove(&sid);
				}
				if m.opened.is_empty() && m.received.is_empty() {
					members.remove(&id);
				}
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 1));

	#[test]
	fn a_filling_table_lowers_the_cap_per_device() {
		let now = Instant::now();
		let addr = "203.0.113.1:1".parse().unwrap();
		let mut t = Sessions::default();
		let open = |t: &mut Sessions, id: u32, sid| {
			let ok = t.make_room_within(DeviceId(id), IP, now, usize::MAX, 40);
			if ok {
				t.insert(
					sid,
					Session {
						requester: DeviceId(id),
						requester_addr: addr,
						source: IP,
						target: DeviceId(9),
						target_addr: addr,
						last_seen: now,
						moved_at: None,
						member_moved: [None, None],
						relayed_at: None,
					},
				);
			}
			ok
		};
		let mut sid = 0;
		let mut fill = |t: &mut Sessions, id| {
			(0..100)
				.filter(|_| {
					sid += 1;
					open(t, id, sid)
				})
				.count()
		};
		// Alone: up to half the table. Then 8 each, until the total is reached.
		assert_eq!(fill(&mut t, 1), 20);
		assert_eq!(fill(&mut t, 2), MAX_SESSIONS_PER_DEVICE_BUSY);
		assert_eq!(fill(&mut t, 3), MAX_SESSIONS_PER_DEVICE_BUSY);
		assert_eq!(fill(&mut t, 4), 4);
		assert_eq!(t.len(), 40);
	}
}
