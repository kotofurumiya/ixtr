//! A concurrent map that stays within a weight budget by evicting entries.
//!
//! Keys are spread over independently locked shards, so threads working on
//! different names rarely wait on each other. Each shard evicts with the
//! CLOCK (second chance) policy: entries wait in a ring in insertion order,
//! a hit sets a flag on the entry, and the eviction hand passes over a
//! flagged entry once, clearing the flag, before it may take it. This keeps
//! entries that are read often while costing a hit only a shared lock and
//! one relaxed store.

use std::borrow::Borrow;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Most shards a cache is split into. Expiry sweeps hold one shard's write
/// lock while they walk it, so a large cache needs many small shards to keep
/// lookups that land on the swept shard from waiting long.
const MAX_SHARDS: usize = 1024;

/// Least budget a shard gets. A small cache uses fewer shards so that its
/// budget is not split into pieces too small to hold a typical entry.
const MIN_SHARD_BUDGET: usize = 64 * 1024;

/// A value that charges a weight against the cache budget.
pub trait Weighted {
    /// What this value counts against the budget, in the unit the budget
    /// was given in. A value weighing zero is never evicted.
    fn weight(&self) -> usize;

    /// Drops what eviction may take from this value and returns `true` when
    /// nothing worth keeping is left, so the entry is removed. Afterwards
    /// [`Weighted::weight`] must return zero. The default gives up the whole
    /// value.
    fn shed(&mut self) -> bool {
        true
    }
}

/// A concurrent map bounded by the total weight of its values.
pub struct ClockCache<K, V> {
    shards: Box<[RwLock<Shard<K, V>>]>,
    hasher: RandomState,
    shard_budget: usize,
    evictions: AtomicU64,
}

struct Slot<V> {
    value: V,
    weight: usize,
    referenced: AtomicBool,
    /// The ring position that stands for this slot, or `None` while the slot
    /// weighs nothing and so is never evicted.
    ticket: Option<u64>,
}

/// Keys in the order the eviction hand reaches them.
///
/// Each position carries a ticket. A slot that is replaced or moved keeps
/// its old position in the queue, and the ticket tells that stale position
/// apart from the slot's current one.
struct Ring<K> {
    queue: VecDeque<(K, u64)>,
    next_ticket: u64,
}

impl<K> Ring<K> {
    /// Queues `key` behind every other position and returns its ticket.
    fn push(&mut self, key: K) -> u64 {
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.queue.push_back((key, ticket));
        ticket
    }
}

struct Shard<K, V> {
    map: HashMap<K, Slot<V>>,
    ring: Ring<K>,
    weight: usize,
}

// Every shard operation leaves the shard consistent at each point where a
// caller's closure may panic, so a poisoned lock is safe to keep using.
fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

impl<K: Hash + Eq + Clone, V: Weighted> ClockCache<K, V> {
    /// Creates an empty cache holding at most `budget` total weight.
    pub fn new(budget: usize) -> Self {
        let wanted = (budget / MIN_SHARD_BUDGET).clamp(1, MAX_SHARDS);
        // A power of two keeps the shard choice a mask; round down so every
        // shard still gets at least the minimum budget.
        let count = 1 << wanted.ilog2();
        let shards = (0..count)
            .map(|_| {
                RwLock::new(Shard {
                    map: HashMap::new(),
                    ring: Ring {
                        queue: VecDeque::new(),
                        next_ticket: 0,
                    },
                    weight: 0,
                })
            })
            .collect();
        Self {
            shards,
            hasher: RandomState::new(),
            shard_budget: budget / count,
            evictions: AtomicU64::new(0),
        }
    }

    /// Calls `read` with the value under `key` and returns what it returns.
    ///
    /// A `Some` from `read` counts as a hit and protects the entry from the
    /// next pass of the eviction hand; return `None` for a value that should
    /// not count, such as an expired one.
    pub fn get<Q, R>(&self, key: &Q, read_value: impl FnOnce(&V) -> Option<R>) -> Option<R>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let shard = read(self.shard(key));
        let slot = shard.map.get(key)?;
        let found = read_value(&slot.value)?;
        // Skip the store when the flag is already set so that a popular entry
        // does not bounce its cache line between readers.
        if !slot.referenced.load(Ordering::Relaxed) {
            slot.referenced.store(true, Ordering::Relaxed);
        }
        Some(found)
    }

    /// Calls `change` with the value under `key`, or `None` when there is
    /// none, and stores whatever it leaves: setting `None` removes the entry.
    /// Evicts other entries afterwards if the shard went over its budget.
    pub fn update<R>(&self, key: K, change: impl FnOnce(&mut Option<V>) -> R) -> R {
        let mut shard = write(self.shard(&key));
        let output = shard.update(key, change);
        let evicted = shard.evict_over(self.shard_budget);
        if evicted > 0 {
            self.evictions.fetch_add(evicted, Ordering::Relaxed);
        }
        output
    }

    /// Keeps only the entries for which `keep` returns `true`. `keep` may
    /// change the value it is given.
    pub fn retain(&self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        for shard in &self.shards {
            write(shard).retain(&mut keep);
        }
    }

    /// Number of entries held.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| read(s).map.len()).sum()
    }

    /// `true` when no entry is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total weight of the entries held.
    pub fn weight(&self) -> usize {
        self.shards.iter().map(|s| read(s).weight).sum()
    }

    /// Number of entries evicted to stay within the budget since creation.
    pub fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    fn shard<Q: Hash + ?Sized>(&self, key: &Q) -> &RwLock<Shard<K, V>> {
        // The high bits pick the shard, leaving the low bits that the shard's
        // own map uses for bucket choice independent of it.
        let hash = self.hasher.hash_one(key);
        let index = (hash >> 32) as usize & (self.shards.len() - 1);
        &self.shards[index]
    }
}

impl<K: Hash + Eq + Clone, V: Weighted> Shard<K, V> {
    fn update<R>(&mut self, key: K, change: impl FnOnce(&mut Option<V>) -> R) -> R {
        // The slot leaves the map while `change` runs, so a panic in it
        // loses the entry instead of leaving its weight miscounted.
        let (mut value, referenced, ticket) = match self.map.remove(&key) {
            Some(slot) => {
                self.weight -= slot.weight;
                (Some(slot.value), slot.referenced.into_inner(), slot.ticket)
            }
            None => (None, false, None),
        };
        let output = change(&mut value);
        if let Some(value) = value {
            let mut slot = Slot {
                weight: value.weight(),
                value,
                referenced: AtomicBool::new(referenced),
                ticket,
            };
            if slot.weight > 0 && slot.ticket.is_none() {
                slot.ticket = Some(self.ring.push(key.clone()));
            }
            self.weight += slot.weight;
            self.map.insert(key, slot);
        }
        // Replacing and removing entries leaves stale positions behind.
        if self.ring.queue.len() > 2 * self.map.len() + 64 {
            self.compact_ring();
        }
        output
    }

    fn retain(&mut self, keep: &mut impl FnMut(&K, &mut V) -> bool) {
        let Self { map, weight, .. } = self;
        map.retain(|key, slot| {
            *weight -= slot.weight;
            if !keep(key, &mut slot.value) {
                return false;
            }
            slot.weight = slot.value.weight();
            *weight += slot.weight;
            true
        });
        self.compact_ring();
    }

    /// Moves the eviction hand until the shard is within `budget`, and
    /// returns how many entries it removed.
    fn evict_over(&mut self, budget: usize) -> u64 {
        let mut evicted = 0;
        while self.weight > budget {
            let Some((key, ticket)) = self.ring.queue.pop_front() else {
                break;
            };
            let Some(slot) = self.map.get_mut(&key) else {
                continue;
            };
            if slot.ticket != Some(ticket) {
                continue;
            }
            if slot.weight == 0 {
                slot.ticket = None;
                continue;
            }
            if std::mem::take(slot.referenced.get_mut()) {
                slot.ticket = Some(self.ring.push(key));
                continue;
            }
            let nothing_left = slot.value.shed();
            self.weight -= slot.weight;
            evicted += 1;
            if nothing_left {
                self.map.remove(&key);
            } else {
                debug_assert_eq!(slot.value.weight(), 0, "shed left weight behind");
                slot.weight = 0;
                slot.ticket = None;
            }
        }
        evicted
    }

    /// Drops ring positions that no longer stand for a slot, and gives a
    /// position to every slot that has weight but none.
    fn compact_ring(&mut self) {
        let Self { map, ring, .. } = self;
        ring.queue.retain(|(key, ticket)| {
            map.get(key)
                .is_some_and(|s| s.weight > 0 && s.ticket == Some(*ticket))
        });
        for (key, slot) in map.iter_mut() {
            if slot.weight == 0 {
                slot.ticket = None;
            } else if slot.ticket.is_none() {
                slot.ticket = Some(ring.push(key.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value with a fixed weight, of which `pinned` survives eviction.
    #[derive(Debug, PartialEq)]
    struct Item {
        weight: usize,
        pinned: bool,
    }

    impl Item {
        fn of(weight: usize) -> Self {
            Self {
                weight,
                pinned: false,
            }
        }
    }

    impl Weighted for Item {
        fn weight(&self) -> usize {
            self.weight
        }

        fn shed(&mut self) -> bool {
            self.weight = 0;
            !self.pinned
        }
    }

    fn put(cache: &ClockCache<u32, Item>, key: u32, item: Item) {
        cache.update(key, |slot| *slot = Some(item));
    }

    fn has(cache: &ClockCache<u32, Item>, key: u32) -> bool {
        cache.get(&key, |_| Some(())).is_some()
    }

    #[test]
    fn small_budget_uses_one_shard() {
        let cache = ClockCache::<u32, Item>::new(10);
        assert_eq!(cache.shards.len(), 1);
        let cache = ClockCache::<u32, Item>::new(MIN_SHARD_BUDGET * MAX_SHARDS * 2);
        assert_eq!(cache.shards.len(), MAX_SHARDS);
    }

    #[test]
    fn oldest_unread_entry_is_evicted_first() {
        let cache = ClockCache::new(3);
        for key in 0..3 {
            put(&cache, key, Item::of(1));
        }
        put(&cache, 3, Item::of(1));

        assert!(!has(&cache, 0));
        assert!((1..4).all(|k| has(&cache, k)));
        assert_eq!(cache.weight(), 3);
        assert_eq!(cache.evictions(), 1);
    }

    #[test]
    fn read_entry_gets_a_second_chance() {
        let cache = ClockCache::new(3);
        for key in 0..3 {
            put(&cache, key, Item::of(1));
        }
        assert!(has(&cache, 0));
        put(&cache, 3, Item::of(1));

        assert!(has(&cache, 0));
        assert!(!has(&cache, 1));
    }

    #[test]
    fn a_miss_in_the_reader_does_not_protect_the_entry() {
        let cache = ClockCache::new(2);
        put(&cache, 0, Item::of(1));
        put(&cache, 1, Item::of(1));
        assert!(cache.get(&0, |_| None::<()>).is_none());
        put(&cache, 2, Item::of(1));

        assert!(!has(&cache, 0));
    }

    #[test]
    fn heavy_entry_evicts_several_light_ones() {
        let cache = ClockCache::new(4);
        for key in 0..4 {
            put(&cache, key, Item::of(1));
        }
        put(&cache, 9, Item::of(3));

        assert_eq!(cache.len(), 2);
        assert!(has(&cache, 3) && has(&cache, 9));
    }

    #[test]
    fn pinned_part_survives_eviction_and_stops_counting() {
        let cache = ClockCache::new(2);
        put(
            &cache,
            0,
            Item {
                weight: 1,
                pinned: true,
            },
        );
        put(&cache, 1, Item::of(1));
        put(&cache, 2, Item::of(1));

        assert!(has(&cache, 0));
        assert_eq!(cache.weight(), 2);
        // With no weight it is out of the ring, so later pressure passes it by.
        put(&cache, 3, Item::of(1));
        put(&cache, 4, Item::of(1));
        assert!(has(&cache, 0));
    }

    #[test]
    fn weightless_value_regains_a_place_when_it_gains_weight() {
        let cache = ClockCache::new(2);
        put(&cache, 0, Item::of(0));
        cache.update(0, |slot| slot.as_mut().unwrap().weight = 1);
        put(&cache, 1, Item::of(1));
        put(&cache, 2, Item::of(1));

        assert!(!has(&cache, 0));
    }

    #[test]
    fn update_can_remove_and_replace() {
        let cache = ClockCache::new(10);
        put(&cache, 0, Item::of(4));
        put(&cache, 0, Item::of(2));
        assert_eq!(cache.weight(), 2);

        cache.update(0, |slot| *slot = None);
        assert!(cache.is_empty());
        assert_eq!(cache.weight(), 0);
    }

    #[test]
    fn retain_drops_and_reweighs() {
        let cache = ClockCache::new(10);
        for key in 0..4 {
            put(&cache, key, Item::of(2));
        }
        cache.retain(|key, item| {
            item.weight = 1;
            key % 2 == 0
        });

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.weight(), 2);
    }

    #[test]
    fn churn_keeps_the_ring_bounded() {
        let cache = ClockCache::new(10);
        for round in 0..1000 {
            put(&cache, round % 5, Item::of(1));
            cache.update(round % 5, |slot| *slot = None);
        }
        let shard = cache.shards[0].read().unwrap();
        assert!(shard.ring.queue.len() <= 2 * shard.map.len() + 65);
    }
}
