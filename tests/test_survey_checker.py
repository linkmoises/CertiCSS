"""
Unit tests for survey_checker module

Tests the survey completion tracking functionality for the CertiCSS application.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.survey_checker import (
    has_completed_survey_v2,
    record_survey_completion,
    is_participant_registered,
    requires_survey_completion
)


def test_requires_survey_completion():
    """Test requires_survey_completion function with various event types"""
    
    # Test with encuesta_v2
    evento_v2 = {'instrumento': 'encuesta_v2'}
    assert requires_survey_completion(evento_v2) == True, "Should require survey for encuesta_v2"
    
    # Test with encuesta_v1
    evento_v1 = {'instrumento': 'encuesta_v1'}
    assert requires_survey_completion(evento_v1) == False, "Should not require survey for encuesta_v1"
    
    # Test with null instrumento
    evento_null = {'instrumento': None}
    assert requires_survey_completion(evento_null) == False, "Should not require survey for null instrumento"
    
    # Test with missing instrumento field
    evento_missing = {}
    assert requires_survey_completion(evento_missing) == False, "Should not require survey for missing instrumento"
    
    # Test with alternative field name
    evento_alt = {'instrumento_encuesta': 'encuesta_v2'}
    assert requires_survey_completion(evento_alt) == True, "Should require survey for instrumento_encuesta = encuesta_v2"
    
    # Test with None evento
    assert requires_survey_completion(None) == False, "Should not require survey for None evento"
    
    print("✓ All requires_survey_completion tests passed")


def test_function_signatures():
    """Test that all functions have correct signatures and are callable"""
    
    # Test has_completed_survey_v2
    assert callable(has_completed_survey_v2), "has_completed_survey_v2 should be callable"
    
    # Test record_survey_completion
    assert callable(record_survey_completion), "record_survey_completion should be callable"
    
    # Test is_participant_registered
    assert callable(is_participant_registered), "is_participant_registered should be callable"
    
    # Test requires_survey_completion
    assert callable(requires_survey_completion), "requires_survey_completion should be callable"
    
    print("✓ All function signature tests passed")


if __name__ == '__main__':
    print("Running survey_checker unit tests...\n")
    
    test_function_signatures()
    test_requires_survey_completion()
    
    print("\n✅ All tests passed successfully!")
