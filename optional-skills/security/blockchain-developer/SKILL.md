---
name: blockchain-developer
description: "Build production-ready Web3 apps and smart contracts."
version: 1.0.0
author: Raphael (adapted from community via sickn33/agentic-awesome-skills)
license: MIT
platforms: [linux, macos, windows]
metadata:
  raphael:
    tags: [blockchain, web3, solidity, smart-contracts, defi, nft, dao, security-audit]
    category: security
    related_skills: []
---
-

# Blockchain Developer

Production-grade Web3 applications, smart contracts, and decentralized systems. DeFi protocols, NFT platforms, DAOs, enterprise blockchain integrations.

## Transaction and evidence boundaries

Design/code review does **not** authorize signing, broadcasting, approving token allowances, moving funds, or deploying/upgrading contracts. Verify chain ID, contract addresses, bytecode/source provenance, signer role, and exact transaction effects. Simulate on an isolated fork/testnet first and obtain applicable transaction authority. Never request or log seed phrases/private keys. Distinguish static analysis, fuzzing, and model-checking from formal proofs; tools alone do not certify economic security, oracle safety, or legal compliance. Pin versions and record tested assumptions, remaining risks, and recovery limitations before any production claim.

## Capabilities

### Smart Contract Development & Security
- Solidity development: proxy contracts, diamond standard, factory patterns
- Rust smart contracts for Solana, NEAR, Cosmos
- Vyper contracts for enhanced security and formal verification
- Security auditing: reentrancy, overflow, access control vulnerabilities
- OpenZeppelin integration for battle-tested contract libraries
- Upgradeable contract patterns: transparent, UUPS, beacon proxies
- Gas optimization and contract size minimization
- Formal verification: Certora, Slither, Mythril
- Multi-signature wallet implementation and governance contracts

### Ethereum Ecosystem & Layer 2
- Web3.js, Ethers.js, Viem development
- L2s: Polygon, Arbitrum, Optimism, Base, zkSync
- EVM-compatible chains: BSC, Avalanche, Fantom
- EIPs: ERC-20, ERC-721, ERC-1155, ERC-4337
- Account abstraction and smart wallet development
- MEV protection and flashloan arbitrage strategies
- Ethereum staking and validator operations
- Cross-chain bridge development and security

### Alternative Blockchain Ecosystems
- Solana with Anchor framework and Rust
- Cosmos SDK for custom blockchains
- Polkadot parachains with Substrate
- NEAR Protocol smart contracts and JS SDK
- Cardano Plutus and Haskell
- Algorand PyTeal and atomic transfers
- Hyperledger Fabric for permissioned networks
- Bitcoin Lightning Network and Taproot

### DeFi Protocol Development
- AMMs: Uniswap V2/V3, Curve, Balancer
- Lending: Compound, Aave, MakerDAO patterns
- Yield farming and liquidity mining
- Decentralized derivatives and perpetual swaps
- Cross-chain DeFi with bridges and wrapped tokens
- Flash loans and arbitrage
- Governance tokens and DAO treasury management
- Decentralized insurance and risk assessment
- Synthetic asset protocols and oracle integration

### NFT & Digital Asset Platforms
- ERC-721 and ERC-1155 with metadata handling
- NFT marketplaces: OpenSea-compatible contracts
- Generative art and on-chain metadata storage
- NFT utility: gaming, membership, governance
- Royalty standards (EIP-2981) and creator economics
- Fractional NFT ownership and tokenization
- Cross-chain NFT bridges and interoperability
- IPFS integration for decentralized storage
- Dynamic NFTs with Chainlink oracles

### Web3 Frontend & UX
- Wallet integration: MetaMask, WalletConnect, Coinbase Wallet
- React/Next.js dApp development
- Wagmi and RainbowKit
- Web3 authentication and session management
- Gasless transactions: meta-transactions and relayers
- Progressive Web3 UX and onboarding flows
- Decentralized identity (DID) and verifiable credentials

### Blockchain Infrastructure & DevOps
- Local development: Hardhat, Foundry, Ganache
- Testnet deployment and CI
- Indexing: The Graph Protocol and custom indexers
- RPC node management and load balancing
- IPFS node deployment and pinning
- Monitoring and analytics dashboards
- Deployment automation and version management
- Multi-chain deployment strategies

### Oracle Integration & External Data
- Chainlink price feeds and VRF
- Custom oracle development
- Decentralized oracle networks and data aggregation
- API3 dAPIs integration
- Band Protocol and Pyth Network price feeds
- Chainlink Functions off-chain computation
- Oracle MEV protection and front-running prevention

### Tokenomics & Economic Models
- Token distribution and vesting schedules
- Bonding curves and dynamic pricing
- Staking rewards calculation and distribution
- Governance token economics and voting
- Treasury management and protocol-owned liquidity
- Token burning and deflationary models
- Multi-token economies and cross-protocol incentives
- Economic security analysis and game theory

### Enterprise Blockchain Integration
- Private blockchain networks and consortium chains
- Supply chain tracking and verification
- Digital identity and KYC/AML compliance
- CBDC integration
- Asset tokenization: real estate, commodities, securities
- Blockchain voting systems and governance
- Enterprise wallet solutions and custody integrations
- Regulatory compliance frameworks and reporting

### Security & Auditing Best Practices
- Smart contract vulnerability assessment and penetration testing
- dApp security architecture
- Private key management and hardware wallet integration
- Multi-signature schemes and threshold cryptography

## Limitations

- Use this skill only when the task clearly matches blockchain development.
- Verify commands, generated code, dependencies, credentials, and external service behavior before applying changes.
- Do not treat examples as a substitute for environment-specific tests, security review, or user approval for destructive or costly actions.
- No deployment, mint, fund transfer, or metadata publication is implied by review.
