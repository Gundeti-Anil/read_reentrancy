// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

// ================================================================
//  CASE 1: VULNERABLE
//  public variable + external call before update
//  → attacker can read stale `balances` via public getter
// ================================================================
contract Case1_PublicVarVulnerable {
    mapping(address => uint256) public balances; // public!

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        (bool ok, ) = msg.sender.call{value: amount}(""); // call first
        require(ok);
        balances[msg.sender] = 0; // write after ← VULNERABLE
    }
}

// ================================================================
//  CASE 2: VULNERABLE
//  private variable BUT a public getter function exposes it
//  → attacker can call getBalance() from their callback
// ================================================================
contract Case2_PublicGetterVulnerable {
    mapping(address => uint256) private balances; // private — but exposed via fn

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        (bool ok, ) = msg.sender.call{value: amount}(""); // call first
        require(ok);
        balances[msg.sender] = 0; // write after ← VULNERABLE
    }

    // exposes private var — attacker calls this during callback
    function getBalance(address user) external view returns (uint256) {
        return balances[user];
    }
}

// ================================================================
//  CASE 3: VULNERABLE
//  multiple state vars — only one written after call
//  → only that one should be flagged
// ================================================================
contract Case3_MultipleVars {
    mapping(address => uint256) public balances;
    mapping(address => bool) public hasWithdrawn; // written BEFORE call — safe
    uint256 public totalSupply; // written AFTER call — vulnerable

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0);

        hasWithdrawn[msg.sender] = true; // write BEFORE call — safe

        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);

        balances[msg.sender] = 0; // write AFTER ← VULNERABLE
        totalSupply -= amount; // write AFTER ← VULNERABLE
    }
}

// ================================================================
//  CASE 4: SAFE — nonReentrant guard
//  → should NOT be flagged
// ================================================================
contract Case4_SafeWithGuard {
    mapping(address => uint256) public balances;
    bool private locked;

    modifier nonReentrant() {
        require(!locked);
        locked = true;
        _;
        locked = false;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        // guarded
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}

// ================================================================
//  CASE 5: SAFE — CEI followed correctly
//  state update BEFORE external call
//  → should NOT be flagged
// ================================================================
contract Case5_SafeCEI {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        balances[msg.sender] = 0; // update FIRST ← SAFE
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}

// ================================================================
//  CASE 6: VULNERABLE
//  uses transfer() — still an external call
//  → should be flagged
// ================================================================
contract Case6_TransferVulnerable {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        payable(msg.sender).transfer(amount); // transfer = external call
        balances[msg.sender] = 0; // write after ← VULNERABLE
    }
}
