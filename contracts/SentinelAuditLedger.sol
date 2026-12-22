// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title SentinelAuditLedger
 * @notice Append-only immutable audit commitment ledger storing Merkle roots of
 *         privacy-blinded SentinelForge security records. Raw PII, credentials,
 *         and firmware payloads MUST NEVER be submitted on-chain.
 */
contract SentinelAuditLedger {
    struct BlockAnchor {
        uint256 height;
        bytes32 previousHash;
        bytes32 merkleRoot;
        bytes32 blockHash;
        uint256 entryCount;
        uint256 timestamp;
        address submitter;
    }

    address public immutable owner;
    mapping(address => bool) public validators;
    BlockAnchor[] public anchors;

    event ValidatorUpdated(address indexed validator, bool allowed);
    event BlockAnchored(
        uint256 indexed height,
        bytes32 indexed blockHash,
        bytes32 merkleRoot,
        uint256 entryCount,
        address indexed submitter
    );

    error NotAuthorizedValidator();
    error InvalidChainLink();

    constructor() {
        owner = msg.sender;
        validators[msg.sender] = true;
    }

    function setValidator(address validator, bool allowed) external {
        if (msg.sender != owner) revert NotAuthorizedValidator();
        validators[validator] = allowed;
        emit ValidatorUpdated(validator, allowed);
    }

    function anchorBlock(
        bytes32 previousHash,
        bytes32 merkleRoot,
        uint256 entryCount
    ) external returns (uint256 height, bytes32 blockHash) {
        if (!validators[msg.sender]) revert NotAuthorizedValidator();
        height = anchors.length;
        if (height > 0 && anchors[height - 1].blockHash != previousHash) {
            revert InvalidChainLink();
        }
        blockHash = keccak256(abi.encodePacked(height, previousHash, merkleRoot, entryCount, block.timestamp));
        anchors.push(
            BlockAnchor({
                height: height,
                previousHash: previousHash,
                merkleRoot: merkleRoot,
                blockHash: blockHash,
                entryCount: entryCount,
                timestamp: block.timestamp,
                submitter: msg.sender
            })
        );
        emit BlockAnchored(height, blockHash, merkleRoot, entryCount, msg.sender);
    }

    function chainLength() external view returns (uint256) {
        return anchors.length;
    }
}
