@local @local_qualitytest @accessibility @javascript
Feature: Accessibility of the synthetic feedback page
  Scenario: A student can inspect the feedback page
    Given the following "users" exist:
      | username | firstname | lastname | email |
      | student1 | Synthetic | Student | student@example.invalid |
    And I log in as "student1"
    When I am on "/local/qualitytest/index.php"
    Then I should see "Synthetic feedback"
    And the "#quality-fixture" "css_element" should meet "wcag2a, wcag2aa, wcag21a, wcag21aa, wcag22a, wcag22aa" accessibility standards
