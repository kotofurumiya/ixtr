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
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Most shards a cache is split into.
const MAX_SHARDS: usize = 64;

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
    /// Matches the ring entry that stands for this slot; zero while the slot
    /// has no weight and so sits outside the ring.
    seq: u64,
}

struct Shard<K, V> {
    map: HashMap<K, Slot<V>>,
    /// Keys in the order the eviction hand reaches them. An entry whose
    /// sequence number no longer matches its slot is stale and skipped.
    ring: VecDeque<(K, u64)>,
    weight: usize,
    next_seq: u64,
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
                    ring: VecDeque::new(),
                    weight: 0,
                    next_seq: 1,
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
    pub fn get<Q, R>(&self, key: &Q, read: impl FnOnce(&V) -> Option<R>) -> Option<R>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let shard = self.shard(key).read().unwrap_or_else(|e| e.into_inner());
        let slot = shard.map.get(key)?;
        let found = read(&slot.value)?;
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
        let mut shard = self.shard(&key).write().unwrap_or_else(|e| e.into_inner());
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
            let mut shard = shard.write().unwrap_or_else(|e| e.into_inner());
            let shard = &mut *shard;
            let mut weight = 0;
            shard.map.retain(|key, slot| {
                if !keep(key, &mut slot.value) {
                    return false;
                }
                slot.weight = slot.value.weight();
                weight += slot.weight;
                true
            });
            shard.weight = weight;
            shard.compact_ring();
        }
    }

    /// Number of entries held.
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|e| e.into_inner()).map.len())
            .sum()
    }

    /// `true` when no entry is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total weight of the entries held.
    pub fn weight(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|e| e.into_inner()).weight)
            .sum()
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
        let (key, old) = match self.map.remove_entry(&key) {
            Some((key, slot)) => (key, Some(slot)),
            None => (key, None),
        };
        let (mut value, referenced, seq) = match old {
            Some(slot) => {
                self.weight -= slot.weight;
                (Some(slot.value), slot.referenced.into_inner(), slot.seq)
            }
            None => (None, false, 0),
        };
        let output = change(&mut value);
        if let Some(value) = value {
            let weight = value.weight();
            let mut slot = Slot {
                value,
                weight,
                referenced: AtomicBool::new(referenced),
                seq,
            };
            if weight > 0 && seq == 0 {
                self.enter_ring(&key, &mut slot);
            }
            self.weight += weight;
            self.map.insert(key, slot);
        }
        if self.ring.len() > 2 * self.map.len() + 64 {
            self.compact_ring();
        }
        output
    }

    fn enter_ring(&mut self, key: &K, slot: &mut Slot<V>) {
        slot.seq = self.next_seq;
        self.next_seq += 1;
        self.ring.push_back((key.clone(), slot.seq));
    }

    /// Moves the eviction hand until the shard is within `budget`, and
    /// returns how many entries it removed.
    fn evict_over(&mut self, budget: usize) -> u64 {
        let mut evicted = 0;
        while self.weight > budget {
            let Some((key, seq)) = self.ring.pop_front() else {
                break;
            };
            let Some(slot) = self.map.get_mut(&key).filter(|s| s.seq == seq) else {
                continue;
            };
            if slot.weight == 0 {
                slot.seq = 0;
                continue;
            }
            if *slot.referenced.get_mut() {
                *slot.referenced.get_mut() = false;
                self.ring.push_back((key, seq));
                continue;
            }
            self.weight -= slot.weight;
            evicted += 1;
            if slot.value.shed() {
                self.map.remove(&key);
            } else {
                slot.weight = slot.value.weight();
                slot.seq = 0;
                self.weight += slot.weight;
            }
        }
        evicted
    }

    /// Drops ring entries that no longer stand for a slot, and gives a ring
    /// entry to every slot that has weight but lost its place.
    fn compact_ring(&mut self) {
        let map = &mut self.map;
        self.ring
            .retain(|(key, seq)| map.get(key).is_some_and(|s| s.seq == *seq && s.weight > 0));
        for slot in map.values_mut() {
            if slot.weight == 0 {
                slot.seq = 0;
            }
        }
        let missing: Vec<K> = map
            .iter()
            .filter(|(_, s)| s.weight > 0 && s.seq == 0)
            .map(|(k, _)| k.clone())
            .collect();
        for key in missing {
            let seq = self.next_seq;
            self.next_seq += 1;
            if let Some(slot) = self.map.get_mut(&key) {
                slot.seq = seq;
            }
            self.ring.push_back((key, seq));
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
        let cache = ClockCache::<u32, Item>::new(MIN_SHARD_BUDGET * 1000);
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
        assert!(shard.ring.len() <= 2 * shard.map.len() + 65);
    }
}
