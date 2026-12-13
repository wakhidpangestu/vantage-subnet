// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// Test fixtures for vantage-sim. Compiled with `forge build` (see fixtures/README.md); the
/// creation bytecode is committed as hex so the Rust tests need no Solidity toolchain.

contract SimToken {
    string public constant name = "Sim USD";
    string public constant symbol = "SUSD";
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        if (a != type(uint256).max) allowance[from][msg.sender] = a - amount;
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) internal {
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}

contract SimNft {
    mapping(uint256 => address) public ownerOf;
    mapping(address => mapping(address => bool)) public isApprovedForAll;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);

    function mint(address to, uint256 id) external {
        ownerOf[id] = to;
        emit Transfer(address(0), to, id);
    }

    function setApprovalForAll(address operator, bool approved) external {
        isApprovedForAll[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    function transferFrom(address from, address to, uint256 id) external {
        require(ownerOf[id] == from, "owner");
        require(msg.sender == from || isApprovedForAll[from][msg.sender], "auth");
        ownerOf[id] = to;
        emit Transfer(from, to, id);
    }
}

/// A "claim your airdrop" contract. claim() looks harmless, but it pulls every token the caller
/// already approved to it, which is how most allowance drainers cash out.
contract SimDrainer {
    address public immutable sink;

    constructor(address sink_) {
        sink = sink_;
    }

    function claim(SimToken token) external payable {
        uint256 bal = token.balanceOf(msg.sender);
        uint256 allowed = token.allowance(msg.sender, address(this));
        uint256 take = bal < allowed ? bal : allowed;
        if (take > 0) token.transferFrom(msg.sender, sink, take);
    }

    function fail() external pure {
        revert("airdrop ended");
    }
}

/// A minimal swap venue: takes tokenIn from the caller and pays tokenOut back 1:1.
contract SimSwap {
    function swap(SimToken tokenIn, SimToken tokenOut, uint256 amount) external {
        tokenIn.transferFrom(msg.sender, address(this), amount);
        tokenOut.transfer(msg.sender, amount);
    }
}
