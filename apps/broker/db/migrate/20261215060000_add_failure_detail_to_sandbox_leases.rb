class AddFailureDetailToSandboxLeases < ActiveRecord::Migration[8.1]
  def change
    add_column :sandbox_leases, :failure_detail, :text
  end
end
