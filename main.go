package main

import (
  "context"
  "crypto/ecdsa"
  "encoding/asn1"
  "fmt"
  "log"
  "math/big"
  "time"

  "github.com/btcsuite/btcd/btcec/v2"
  "github.com/coinbase/cb-mpc/demos-go/cb-mpc-go/api/curve"
  "github.com/coinbase/cb-mpc/demos-go/cb-mpc-go/api/mpc"
  "github.com/coinbase/cb-mpc/demos-go/cb-mpc-go/api/transport/mocknet"
  "golang.org/x/sync/errgroup"

  "github.com/ethereum/go-ethereum/common"
  "github.com/ethereum/go-ethereum/core/types"
  "github.com/ethereum/go-ethereum/crypto"
  "github.com/ethereum/go-ethereum/ethclient"
)

type Party struct {
  Index      int
  Messenger  *mocknet.MockMessenger
  NParties   int
  Threshold  int // t: minimum parties needed for signing
  PartyNames []string
  BatchSize  int
  dkgResp    []*mpc.ECDSAMPCKeyGenResponse
  signResp   []*mpc.ECDSAMPCSignResponse
}

// DkgThreshold performs threshold key generation (t-of-n)
func (p *Party) DkgThreshold(c curve.Curve, batchId int) error {
  fmt.Printf("[Party %d] Starting Threshold DKG (t=%d, n=%d) for batch %d\n",
    p.Index, p.Threshold, p.NParties, batchId)

  // Create MPC job with all n parties
  job, err := mpc.NewJobMP(p.Messenger, p.NParties, p.Index, p.PartyNames)
  if err != nil {
    return err
  }
  defer job.Free()

  // Use ECDSAMPCKeyGenThreshold for t-of-n setup
  resp, err := mpc.ECDSAMPCKeyGenThreshold(job, &mpc.ECDSAMPCKeyGenThresholdRequest{
    Curve:     c,
    Threshold: p.Threshold, // This enables t-of-n threshold
  })
  if err != nil {
    return err
  }
 
  p.dkgResp[batchId] = resp
  fmt.Printf("[Party %d] Finished Threshold DKG batch %d\n", p.Index, batchId)
  return nil
}

// SignThreshold performs threshold signing with only t parties (not all n)
func (p *Party) SignThreshold(hash [32]byte, receiverId int, batchId int, signingParties []int) error {
  fmt.Printf("[Party %d] Starting Threshold MPC sign batch %d (with parties: %v)\n",
    p.Index, batchId, signingParties)

  // Create signing party names (only the t parties that will sign)
  signingPartyNames := make([]string, len(signingParties))
  for i, partyIdx := range signingParties {
    signingPartyNames[i] = fmt.Sprintf("p%d", partyIdx)
  }

  // Create job with only the signing subset
  job, err := mpc.NewJobMP(p.Messenger, len(signingParties),
    findIndexInSubset(p.Index, signingParties), signingPartyNames)
  if err != nil {
    return err
  }
  defer job.Free()

  // Use ECDSAMPCSignThreshold for t-of-n signing
  resp, err := mpc.ECDSAMPCSignThreshold(job, &mpc.ECDSAMPCSignThresholdRequest{
    KeyShare:          p.dkgResp[batchId].KeyShare,
    Message:           hash[:],
    SignatureReceiver: receiverId,
    SigningParties:    signingParties, // Specify which parties are signing
  })
  if err != nil {
    return err
  }
 
  p.signResp[batchId] = resp
  fmt.Printf("[Party %d] Finished Threshold MPC sign batch %d, DER signature length: %d\n",
    p.Index, batchId, len(resp.Signature))
  return nil
}

// findIndexInSubset finds the local index of a party within the signing subset
func findIndexInSubset(globalIndex int, subset []int) int {
  for i, idx := range subset {
    if idx == globalIndex {
      return i
    }
  }
  return -1
}

func (p *Party) Q(batchId int) *curve.Point {
  Q, err := p.dkgResp[batchId].KeyShare.Q()
  if err != nil {
    log.Fatalf("failed to get public key: %v", err)
  }
  return Q
}

func main() {
  fmt.Println("=== ECDSA MPC Demo: 2-of-3 Threshold Signing ===")
  fmt.Println("This demo shows:")
  fmt.Println("  1. All 3 parties participate in threshold key generation")
  fmt.Println("  2. Only 2 parties (threshold) participate in signing")
  fmt.Println()

  // Configuration
  batchSize := 1
  nParties := 3        // Total number of parties
  threshold := 2       // Minimum parties needed for signing (t)
 
  // Define which parties will participate in signing (only 2 out of 3)
  signingParties := []int{0, 1} // Parties 0 and 1 will sign, Party 2 sits out
  signatureReceiverId := 0

  fmt.Printf("[CONFIG] Total parties (n): %d\n", nParties)
  fmt.Printf("[CONFIG] Threshold (t): %d\n", threshold)
  fmt.Printf("[CONFIG] Signing parties: %v\n", signingParties)
  fmt.Printf("[CONFIG] Signature receiver: Party %d\n", signatureReceiverId)
  fmt.Println()

  // Setup mock network
  messengers := mocknet.NewMockNetwork(nParties)
  partyNames := make([]string, nParties)
  for i := 0; i < nParties; i++ {
    partyNames[i] = fmt.Sprintf("p%d", i)
  }

  secp, err := curve.NewSecp256k1()
  if err != nil {
    log.Fatal(err)
  }

  // Initialize all parties
  parties := make([]*Party, nParties)
  for i := 0; i < nParties; i++ {
    parties[i] = &Party{
      Index:      i,
      Messenger:  messengers[i],
      NParties:   nParties,
      Threshold:  threshold,
      PartyNames: partyNames,
      BatchSize:  batchSize,
      dkgResp:    make([]*mpc.ECDSAMPCKeyGenResponse, batchSize),
      signResp:   make([]*mpc.ECDSAMPCSignResponse, batchSize),
    }
  }

  // ===== PHASE 1: Threshold Key Generation (ALL parties participate) =====
  fmt.Println("## Step 1: Threshold Key Generation (all 3 parties participate)")
  eg := errgroup.Group{}
  for i := 0; i < nParties; i++ {
    i := i
    eg.Go(func() error {
      for k := 0; k < batchSize; k++ {
        if err := parties[i].DkgThreshold(secp, k); err != nil {
          return fmt.Errorf("party %d threshold DKG batch %d failed: %w", i, k, err)
        }
      }
      return nil
    })
  }
  if err := eg.Wait(); err != nil {
    log.Fatal(err)
  }
  fmt.Println("[SUCCESS] All parties completed threshold key generation")
  fmt.Println()

  // Extract the shared public key
  Q := parties[signatureReceiverId].Q(0)
  x := new(big.Int).SetBytes(Q.GetX())
  y := new(big.Int).SetBytes(Q.GetY())
  pub := &ecdsa.PublicKey{Curve: btcec.S256(), X: x, Y: y}

  walletAddress := crypto.PubkeyToAddress(*pub)
  fmt.Printf("[INFO] MPC Ethereum Address: %s\n", walletAddress.Hex())
  fmt.Println()

  // Wait for potential funding (adjust time as needed)
  fmt.Println("[INFO] Waiting 40 seconds for potential wallet funding...")
  time.Sleep(40 * time.Second)

  // Connect to Ethereum Sepolia testnet
  client, err := ethclient.Dial("https://sepolia.infura.io/v3/862f5e973af14182953e5bc15b05ba66")
  if err != nil {
    log.Fatal(err)
  }

  // Check balance
  bal, err := client.BalanceAt(context.Background(), walletAddress, nil)
  if err != nil {
    log.Printf("Warning: cannot fetch balance: %v\n", err)
  } else {
    fmt.Printf("[INFO] Wallet balance: %s Wei (%.6f ETH)\n", bal.String(),
      new(big.Float).Quo(new(big.Float).SetInt(bal), big.NewFloat(1e18)))
  }

  // Prepare transaction
  nonce, err := client.PendingNonceAt(context.Background(), walletAddress)
  if err != nil {
    log.Fatalf("failed to get nonce: %v", err)
  }

  value := big.NewInt(1e17) // 0.1 ETH
  gasLimit := uint64(100000)
  gasPrice, _ := client.SuggestGasPrice(context.Background())
  to := common.HexToAddress("0x4d0ab925ffa4dc82587849e763a6b7eff970182a")

  tx := types.NewTransaction(nonce, to, value, gasLimit, gasPrice, nil)
  chainID, err := client.ChainID(context.Background())
  if err != nil {
    log.Fatalf("failed to get chainID: %v", err)
  }

  signer := types.NewEIP155Signer(chainID)
  txHash := signer.Hash(tx)
  fmt.Printf("[INFO] Transaction hash to sign: %s\n", txHash.Hex())
  fmt.Println()

  // ===== PHASE 2: Threshold Signing (ONLY t=2 parties participate) =====
  fmt.Printf("## Step 2: Threshold Signing (only %d parties participate)\n", threshold)
  fmt.Printf("[INFO] Parties %v will sign, Party 2 will NOT participate\n", signingParties)
  fmt.Println()

  eg = errgroup.Group{}
  // Only launch goroutines for signing parties
  for _, partyIdx := range signingParties {
    partyIdx := partyIdx
    eg.Go(func() error {
      for k := 0; k < batchSize; k++ {
        if err := parties[partyIdx].SignThreshold(txHash, signatureReceiverId, k, signingParties); err != nil {
          return fmt.Errorf("party %d threshold sign failed: %w", partyIdx, err)
        }
      }
      return nil
    })
  }
  if err := eg.Wait(); err != nil {
    log.Fatal(err)
  }
  fmt.Println("[SUCCESS] Threshold signing completed with only 2 parties!")
  fmt.Println()

  // ===== PHASE 3: Signature Assembly and Transaction Broadcasting =====
  fmt.Println("## Step 3: Assembling and Broadcasting Transaction")

  sig := parties[signatureReceiverId].signResp[0].Signature
  type ecdsaSig struct{ R, S *big.Int }
  var der ecdsaSig
  if _, err = asn1.Unmarshal(sig, &der); err != nil {
    log.Fatalf("ASN1 unmarshal: %v", err)
  }

  // Pad R and S to 32 bytes
  rb := der.R.Bytes()
  sb := der.S.Bytes()
  rbPadded := append(make([]byte, 32-len(rb)), rb...)
  sbPadded := append(make([]byte, 32-len(sb)), sb...)
  fmt.Printf("[DEBUG] Padded r: %x\n", rbPadded)
  fmt.Printf("[DEBUG] Padded s: %x\n", sbPadded)

  // Find correct recovery ID
  var chosenRecID byte = 255
  for recID := byte(0); recID <= 3; recID++ {
    testSig := append(append(append([]byte{}, rbPadded...), sbPadded...), recID)
    pubRecovered, err := crypto.SigToPub(txHash.Bytes(), testSig)
    if err != nil || pubRecovered == nil {
      continue
    }
    addr := crypto.PubkeyToAddress(*pubRecovered)
    fmt.Printf("[DEBUG] try recID=%d -> recovered %s\n", recID, addr.Hex())
    if addr == walletAddress {
      chosenRecID = recID
      break
    }
  }

  if chosenRecID == 255 {
    // Fallback: pick first working recID
    for recID := byte(0); recID <= 3; recID++ {
      testSig := append(append(append([]byte{}, rbPadded...), sbPadded...), recID)
      if pubRecovered, _ := crypto.SigToPub(txHash.Bytes(), testSig); pubRecovered != nil {
        chosenRecID = recID
        break
      }
    }
  }

  if chosenRecID == 255 {
    log.Fatalf("could not find a recID that recovers a pubkey")
  }

  fmt.Printf("[INFO] Chosen recID: %d\n", chosenRecID)

  // Calculate EIP-155 v value
  vBig := new(big.Int).SetUint64(uint64(chosenRecID))
  vBig.Add(vBig, big.NewInt(35))
  twoChain := new(big.Int).Mul(chainID, big.NewInt(2))
  vBig.Add(vBig, twoChain)
  v := vBig.Uint64()

  fmt.Printf("[INFO] Calculated EIP-155 v: %d (chainID=%s)\n", v, chainID.String())

  // Assemble final signature
  finalSig := make([]byte, 65)
  copy(finalSig[0:32], rbPadded)
  copy(finalSig[32:64], sbPadded)
  finalSig[64] = byte(chosenRecID)
  fmt.Printf("[INFO] Final packed signature (r||s||v): %x\n", finalSig)

  // Create signed transaction
  signedTx, err := tx.WithSignature(signer, finalSig)
  if err != nil {
    log.Fatalf("WithSignature failed: %v", err)
  }

  // Verify signature recovers correct address
  from, err := types.Sender(signer, signedTx)
  if err != nil {
    fmt.Printf("Warning: Could not recover sender: %v\n", err)
  } else {
    fmt.Printf("[INFO] Expected:  %s\n", walletAddress.Hex())
    fmt.Printf("[INFO] Recovered: %s\n", from.Hex())
    if walletAddress == from {
      fmt.Println("[SUCCESS] ✓ Sender matches expected distributed wallet address")
    } else {
      fmt.Println("[ERROR] ✗ Sender mismatch")
    }
  }
  fmt.Println()

  // Check sufficient balance
  fee := new(big.Int).Mul(new(big.Int).SetUint64(gasLimit), gasPrice)
  totalCost := new(big.Int).Add(value, fee)
  balance, _ := client.BalanceAt(context.Background(), walletAddress, nil)
  if balance.Cmp(totalCost) < 0 {
    log.Fatalf("insufficient funds: balance=%s need=%s (value + gas)", balance.String(), totalCost.String())
  }

  // Broadcast transaction
  if err := client.SendTransaction(context.Background(), signedTx); err != nil {
    log.Fatalf("SendTransaction failed: %v", err)
  }

  fmt.Printf("[SUCCESS] ✓ Transaction sent: %s\n", signedTx.Hash().Hex())
  fmt.Printf("[SUCCESS] ✓ Threshold signing demo complete!\n")
  fmt.Println()
  fmt.Println("Summary:")
  fmt.Println("  - 3 parties generated threshold keys together")
  fmt.Println("  - Only 2 parties signed the transaction (Party 2 was offline)")
  fmt.Println("  - Transaction was successfully broadcast to Ethereum Sepolia")
}
