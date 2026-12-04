-- Grounded in qmoosa-pqc-mlkem-sdk (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_mlkem_sdkUnitCostWei : Nat := 100000
def qmoosa_pqc_mlkem_sdkMaxCap : Nat := 10000
def qmoosa_pqc_mlkem_sdkDecimals : Nat := 18
inductive QmoosaPqcMlkemSdkErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
