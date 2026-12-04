import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_pqc_mlkem_sdkSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_pqc_mlkem_sdkMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
