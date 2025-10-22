
## Overview

GuardAI is a sophisticated blockchain fraud detection engine built on the Stacks blockchain using Clarity smart contracts. It identifies and mitigates DeFi exploits by analyzing transaction patterns, monitoring suspicious activities, and implementing automated security responses.

## Features

### Core Fraud Detection
- **Transaction Pattern Analysis**: Monitors unusual transaction volumes, frequencies, and amounts
- **Address Risk Scoring**: Maintains dynamic risk scores for wallet addresses based on behavior
- **DeFi Exploit Detection**: Identifies common exploit patterns like flash loans, reentrancy attacks, and price manipulation
- **Real-time Alert System**: Triggers alerts when suspicious activities are detected

### Security Measures
- **Address Blacklisting**: Automatically blacklists addresses involved in confirmed fraud
- **Transaction Freezing**: Temporarily halts suspicious transactions for review
- **Risk Assessment**: Provides real-time risk scores for transactions and addresses
- **Fraud Reporting**: Community-driven fraud reporting with reputation-based validation

### Administrative Controls
- **Multi-tier Admin System**: Supports multiple admin levels with different permissions
- **Configuration Management**: Adjustable thresholds and parameters for detection algorithms
- **Emergency Response**: Immediate response capabilities for critical threats
- **Audit Trail**: Complete transaction and decision history for compliance

## Smart Contract Architecture

### Main Contract: `fraud-detection.clar`
The core contract implementing the fraud detection engine with the following components:

#### Data Structures
- **Risk Profiles**: Comprehensive risk assessment for each address
- **Transaction History**: Historical data for pattern analysis
- **Blacklist Management**: Maintained list of flagged addresses
- **Alert System**: Event logging and notification system

#### Key Functions
- `analyze-transaction`: Core fraud detection analysis
- `update-risk-score`: Dynamic risk score calculation
- `report-fraud`: Community fraud reporting
- `admin-blacklist`: Administrative controls
- `get-risk-assessment`: Public risk query interface

## Getting Started

### Prerequisites
- [Clarinet](https://github.com/hirosystems/clarinet) installed
- Node.js (for testing)
- Stacks wallet for deployment

### Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd GuardAI
```

2. Install dependencies:
```bash
npm install
```

3. Check contract syntax:
```bash
clarinet check
```

4. Run tests:
```bash
clarinet test
```

### Deployment

1. Configure your deployment settings in `settings/Testnet.toml` or `settings/Mainnet.toml`
2. Deploy using Clarinet:
```bash
clarinet deployments generate --testnet
clarinet deployments apply --testnet
```

## Usage Examples

### Analyzing a Transaction
```clarity
(contract-call? .fraud-detection analyze-transaction 
  'SP1HTBVD3JG9C05J7HDJKDYR7QM6XHH1VPC0K2J5N 
  u1000000)
```

### Checking Risk Score
```clarity
(contract-call? .fraud-detection get-risk-score 
  'SP1HTBVD3JG9C05J7HDJKDYR7QM6XHH1VPC0K2J5N)
```

### Reporting Fraud
```clarity
(contract-call? .fraud-detection report-fraud 
  'SUSPICIOUS_ADDRESS 
  u100 
  "Suspected reentrancy attack")
```

## Configuration

### Risk Thresholds
- **Low Risk**: Score 0-30 (Normal transactions)
- **Medium Risk**: Score 31-70 (Monitoring required)
- **High Risk**: Score 71-100 (Potential fraud)

### Detection Parameters
- Transaction volume threshold: 10,000 STX
- Frequency threshold: 10 transactions per block
- Price deviation threshold: 15%
- Flash loan detection: Active

## Security Considerations

- All administrative functions require proper authorization
- Risk calculations use multiple data sources for accuracy
- Emergency functions are time-locked for safety
- Community reporting includes reputation verification

## Contributing

1. Fork the repository
2. Create a feature branch
3. Write tests for new functionality
4. Ensure all tests pass with `clarinet test`
5. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Support

For support, please open an issue on GitHub or contact the development team.

## Roadmap

- [ ] Machine learning integration for pattern recognition
- [ ] Cross-chain fraud detection
- [ ] Advanced visualization dashboard
- [ ] Integration with major DeFi protocols
- [ ] Mobile alert system