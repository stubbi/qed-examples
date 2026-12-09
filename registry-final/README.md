# Transitive registry fixture

This pure Lean 4.33.1 project imports the existing registry-client and independent registry-alt
packages. Registry-base is inherited through registry-client. The proof uses the checked
declarations from both direct dependencies and the inherited package.
