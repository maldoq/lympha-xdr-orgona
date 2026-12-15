"""Moteur de Lympha : aucune dépendance à l'interface graphique.

Chaque module suit le même principe :
  1. une fonction ``plan_*`` / ``scan`` qui ANALYSE et renvoie des ``Action`` (aucun effet de bord) ;
  2. ``executor.execute`` qui APPLIQUE une liste d'actions validée par l'utilisateur.

Toutes les fonctions longues acceptent ``progress`` (int 0-100) et ``log`` (str) en callbacks,
ce qui permet de les brancher sur l'interface, sur une CLI ou plus tard sur un service.
"""
