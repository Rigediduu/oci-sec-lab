```mermaid
flowchart TB
  %% OCI Security Lab - Architecture (sec-lab)

  subgraph C[Compartment: sec-lab]
    subgraph IAM[IAM]
      P1[Policy: developers-compute-policy]
      P2[Policy: security-review-readonly]
      G1[Group: Developers]
      G2[Group: Security-Review]
      U1[User: dev-user]
      U2[User: sec-user]
      U1 --> G1
      U2 --> G2
      P1 --> G1
      P2 --> G2
    end

    subgraph NET[Networking: sec-lab-vcn]
      VCN[VCN: sec-lab-vcn]
      RT[Route Table: Default\n0.0.0.0/0 → IGW]
      SL[Security List: Default\nIngress: TCP/22 from 0.0.0.0/0\nICMP limited]
      IGW[Internet Gateway: sec-lab-igw]
      SUB[Public Subnet: sec-lab-vcn-subnet]
      VCN --> SUB
      VCN --> RT
      VCN --> SL
      VCN --> IGW
      SUB --> RT
      SUB --> SL
      RT --> IGW
    end

    subgraph CMP[Compute]
      INS[Instance: sec-lab-instance\nOracle Linux]
      VNIC[VNIC: sec-lab-vnic]
      PIP[Public IP: assigned]
      BV[Boot Volume: encrypted]
      INS --> VNIC
      VNIC --> PIP
      INS --> BV
    end

    SUB --> INS
  end

  INTERNET[(Internet)] --> IGW
```
