import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_pqc_mlkem_sdkInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_pqc_mlkem_sdkMint qmoosa_pqc_mlkem_sdkInit 2 (2 * qmoosa_pqc_mlkem_sdkUnitCostWei)).isSome = true := by decide
example : qmoosa_pqc_mlkem_sdkMint { qmoosa_pqc_mlkem_sdkInit with locked := 2 } 1 qmoosa_pqc_mlkem_sdkUnitCostWei = none := by decide
example : qmoosa_pqc_mlkem_sdkAcceptOwner qmoosa_pqc_mlkem_sdkInit 0 = none := by decide
end LeanVerify
