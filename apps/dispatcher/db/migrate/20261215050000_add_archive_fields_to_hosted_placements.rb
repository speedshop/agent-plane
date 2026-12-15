class AddArchiveFieldsToHostedPlacements < ActiveRecord::Migration[8.1]
  def change
    change_table :hosted_placements, bulk: true do |t|
      t.datetime :archived_at
      t.string :archive_reason
      t.string :template_name
    end
  end
end
