use core::poseidon::poseidon_hash_span;

/// Card float check: leaves are (id, balance, salt) triples, count a power of two.
/// Outputs [root, float]. Fails if a balance is >= 2^42 or the sum exceeds the float.
#[executable]
fn main(float: u64, leaves: Array<felt252>) -> Array<felt252> {
    let n = leaves.len() / 3;
    let mut level: Array<felt252> = array![];
    let mut sum: u128 = 0;
    let mut i = 0;
    while i < n {
        let id = *leaves.at(3 * i);
        let bal = *leaves.at(3 * i + 1);
        let salt = *leaves.at(3 * i + 2);
        let b: u64 = bal.try_into().unwrap();
        assert(b < 0x40000000000, 'balance out of range');
        sum += b.into();
        level.append(poseidon_hash_span(array![2, id, bal, salt].span()));
        i += 1;
    };
    assert(sum <= float.into(), 'float short');
    while level.len() > 1 {
        let mut next: Array<felt252> = array![];
        let mut j = 0;
        while j < level.len() {
            next.append(poseidon_hash_span(array![1, *level.at(j), *level.at(j + 1)].span()));
            j += 2;
        };
        level = next;
    };
    array![*level.at(0), float.into()]
}
