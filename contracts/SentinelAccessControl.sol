// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title SentinelAccessControl
 * @notice Decentralized, attestation-gated RBAC smart contract for SentinelForge.
 *         Mirrors the deterministic on-chain policy VM executed inside
 *         apps/api/src/services/blockchainLedger.ts.
 */
contract SentinelAccessControl {
    enum Role {
        NONE,
        VIEWER,
        AUDITOR,
        ANALYST,
        ADMIN,
        OWNER
    }

    struct PolicyRule {
        bool exists;
        Role minRole;
        bool requiresAttestation;
        bool active;
    }

    address public governance;
    mapping(address => Role) public roles;
    mapping(address => bool) public isolatedOperators;
    mapping(bytes32 => bool) public validAttestations; // keccak256(orgId, deviceId, attestationId)
    mapping(bytes32 => PolicyRule) public policies;     // keccak256(actionName)

    event RoleGranted(address indexed account, Role role, address indexed by);
    event RoleRevoked(address indexed account, address indexed by);
    event OperatorIsolated(address indexed account, string reason, address indexed by);
    event OperatorRestored(address indexed account, address indexed by);
    event AttestationRegistered(bytes32 indexed commitment, uint256 timestamp);
    event AttestationRevoked(bytes32 indexed commitment, uint256 timestamp);
    event PolicyUpdated(bytes32 indexed actionHash, Role minRole, bool requiresAttestation, bool active);

    error Unauthorized();
    error OperatorQuarantined();
    error AttestationRequired();
    error InvalidAddress();

    modifier onlyRole(Role required) {
        if (isolatedOperators[msg.sender]) revert OperatorQuarantined();
        if (uint8(roles[msg.sender]) < uint8(required)) revert Unauthorized();
        _;
    }

    constructor() {
        governance = msg.sender;
        roles[msg.sender] = Role.OWNER;
        _setPolicy("scan:run", Role.ANALYST, true, true);
        _setPolicy("node:isolate", Role.ADMIN, false, true);
        _setPolicy("key:rotate", Role.OWNER, false, true);
        _setPolicy("audit:read", Role.AUDITOR, false, true);
        _setPolicy("contract:write", Role.ADMIN, false, true);
    }

    function _setPolicy(string memory action, Role minRole, bool requiresAttestation, bool active) internal {
        bytes32 h = keccak256(bytes(action));
        policies[h] = PolicyRule({
            exists: true,
            minRole: minRole,
            requiresAttestation: requiresAttestation,
            active: active
        });
        emit PolicyUpdated(h, minRole, requiresAttestation, active);
    }

    function setPolicy(
        string calldata action,
        Role minRole,
        bool requiresAttestation,
        bool active
    ) external onlyRole(Role.ADMIN) {
        _setPolicy(action, minRole, requiresAttestation, active);
    }

    function grantRole(address account, Role role) external onlyRole(Role.OWNER) {
        if (account == address(0)) revert InvalidAddress();
        roles[account] = role;
        emit RoleGranted(account, role, msg.sender);
    }

    function revokeRole(address account) external onlyRole(Role.OWNER) {
        roles[account] = Role.NONE;
        emit RoleRevoked(account, msg.sender);
    }

    function isolateOperator(address account, string calldata reason) external onlyRole(Role.ADMIN) {
        if (account == address(0)) revert InvalidAddress();
        isolatedOperators[account] = true;
        emit OperatorIsolated(account, reason, msg.sender);
    }

    function restoreOperator(address account) external onlyRole(Role.OWNER) {
        isolatedOperators[account] = false;
        emit OperatorRestored(account, msg.sender);
    }

    function registerAttestation(bytes32 commitment) external onlyRole(Role.ANALYST) {
        validAttestations[commitment] = true;
        emit AttestationRegistered(commitment, block.timestamp);
    }

    function revokeAttestation(bytes32 commitment) external onlyRole(Role.ADMIN) {
        validAttestations[commitment] = false;
        emit AttestationRevoked(commitment, block.timestamp);
    }

    function checkAccess(
        address account,
        string calldata action,
        bytes32 attestationCommitment
    ) external view returns (bool allowed, string memory reason) {
        if (isolatedOperators[account]) return (false, "operator-isolated");
        PolicyRule memory rule = policies[keccak256(bytes(action))];
        if (!rule.exists || !rule.active) return (false, "policy-inactive");
        if (uint8(roles[account]) < uint8(rule.minRole)) return (false, "insufficient-role");
        if (rule.requiresAttestation && !validAttestations[attestationCommitment]) {
            return (false, "missing-attestation");
        }
        return (true, "authorized");
    }
}
