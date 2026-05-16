// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * LendingPool — single contract with multiple read reentrancy cases
 *
 * VULNERABLE functions:
 *   1. withdraw()     — balances written after .call()        → public getter exposes it
 *   2. claimRewards() — rewards written after .call()         → getRewards() exposes it
 *   3. liquidate()    — collateral written after .call()      → public getter + isHealthy() expose it
 *
 * SAFE functions:
 *   4. repay()        — CEI followed, update before call      → should NOT be flagged
 *   5. emergencyExit()— nonReentrant guard                    → should NOT be flagged
 */
contract LendingPool {
    // ── State Variables ──────────────────────────────────────
    mapping(address => uint256) public balances; // public getter
    mapping(address => uint256) public collateral; // public getter
    mapping(address => uint256) private rewards; // private — exposed via getRewards()
    mapping(address => uint256) public debt; // public getter
    mapping(address => bool) public blacklisted; // public getter

    bool private locked;

    modifier nonReentrant() {
        require(!locked, "reentrant");
        locked = true;
        _;
        locked = false;
    }

    // ── Read Functions (these are the "readers" attacker will call) ──

    function getRewards(address user) external view returns (uint256) {
        return rewards[user]; // exposes private rewards
    }

    function isHealthy(address user) external view returns (bool) {
        return collateral[user] >= debt[user] * 2; // reads collateral — stale if called mid-callback
    }

    // ── VULNERABLE 1: withdraw() ─────────────────────────────
    // balances written AFTER .call()
    // attacker reads stale balances via public getter during callback
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);

        (bool ok, ) = msg.sender.call{value: amount}(""); // external call first
        require(ok);

        balances[msg.sender] -= amount; // write after ← VULNERABLE
    }

    // ── VULNERABLE 2: claimRewards() ─────────────────────────
    // rewards written AFTER .call()
    // attacker reads stale rewards via getRewards() during callback
    function claimRewards() external {
        uint256 amount = rewards[msg.sender];
        require(amount > 0);

        (bool ok, ) = msg.sender.call{value: amount}(""); // external call first
        require(ok);

        rewards[msg.sender] = 0; // write after ← VULNERABLE
    }

    // ── VULNERABLE 3: liquidate() ────────────────────────────
    // collateral written AFTER .call()
    // attacker reads stale collateral via public getter OR isHealthy() during callback
    function liquidate(address user) external {
        require(collateral[user] < debt[user]);

        uint256 seized = collateral[user];
        (bool ok, ) = msg.sender.call{value: seized}(""); // external call first
        require(ok);

        collateral[user] = 0; // write after ← VULNERABLE
        debt[user] = 0; // write after ← VULNERABLE
    }

    // ── SAFE 4: repay() ──────────────────────────────────────
    // debt updated BEFORE the call — CEI followed
    // should NOT be flagged
    function repay() external payable {
        require(msg.value > 0);
        debt[msg.sender] -= msg.value; // update FIRST ← SAFE

        (bool ok, ) = msg.sender.call{value: 0}("");
        require(ok);
    }

    // ── SAFE 5: emergencyExit() ──────────────────────────────
    // nonReentrant guard — should NOT be flagged
    function emergencyExit() external nonReentrant {
        uint256 amount = balances[msg.sender];
        require(amount > 0);

        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);

        balances[msg.sender] = 0;
    }
}
