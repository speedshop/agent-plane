class TrackStructuredPaneOutput < ActiveRecord::Migration[8.1]
  def change
    add_column :hosted_placements, :pane_output_offset, :bigint
    add_column :hosted_placements, :pane_output_fragment, :text
  end
end
