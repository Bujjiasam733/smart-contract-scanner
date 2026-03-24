// SPDX-License-Identifier: MIT
pragma solidity ^0.7.0;

contract VulnerableBank {

    mapping(address => uint) public balances;
    address public owner = 0x1234567890123456789012345678901234567890;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success);
        balances[msg.sender] -= amount;
    }

    function transfer(address to, uint amount) public {
        require(tx.origin == owner);
        balances[to] += amount;
    }

    function emergencyStop() public {
        require(msg.sender == owner);
        selfdestruct(payable(owner));
    }

    function riskyCall(address target, bytes memory data) public {
        target.call(data);
    }
}
